<?php
/**
 * Database layer for WP-Local-WAF WordPress plugin.
 * Stores security events, IP allow/ban lists, and Safe-Apply rollback checkpoints.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WPLW_Database {

	public static function events_table(): string {
		global $wpdb;
		return $wpdb->prefix . 'wplw_events';
	}

	public static function ip_rules_table(): string {
		global $wpdb;
		return $wpdb->prefix . 'wplw_ip_rules';
	}

	public static function pending_table(): string {
		global $wpdb;
		return $wpdb->prefix . 'wplw_pending_changes';
	}

	public static function install(): void {
		global $wpdb;
		$charset = $wpdb->get_charset_collate();
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';

		$events  = self::events_table();
		$ips     = self::ip_rules_table();
		$pending = self::pending_table();

		dbDelta( "CREATE TABLE {$events} (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			layer VARCHAR(16) NOT NULL DEFAULT 'php',
			client_ip VARCHAR(45) NOT NULL,
			country_code VARCHAR(4) NOT NULL DEFAULT '',
			method VARCHAR(10) NOT NULL DEFAULT 'GET',
			uri VARCHAR(512) NOT NULL DEFAULT '',
			user_agent VARCHAR(255) NOT NULL DEFAULT '',
			rule_id VARCHAR(64) NOT NULL DEFAULT '',
			rule_msg VARCHAR(255) NOT NULL DEFAULT '',
			action VARCHAR(32) NOT NULL DEFAULT 'allow',
			PRIMARY KEY (id),
			KEY idx_created_at (created_at),
			KEY idx_client_ip (client_ip),
			KEY idx_action (action),
			KEY idx_cc (country_code)
		) {$charset};" );

		dbDelta( "CREATE TABLE {$ips} (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			cidr VARCHAR(64) NOT NULL,
			list_type VARCHAR(16) NOT NULL,
			source VARCHAR(32) NOT NULL DEFAULT 'manual',
			reason VARCHAR(255) NOT NULL DEFAULT '',
			expires_at DATETIME NULL,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (id),
			UNIQUE KEY uniq_cidr_type (cidr, list_type)
		) {$charset};" );

		dbDelta( "CREATE TABLE {$pending} (
			id VARCHAR(40) NOT NULL,
			change_type VARCHAR(32) NOT NULL,
			description VARCHAR(255) NOT NULL,
			snapshot_json LONGTEXT NOT NULL,
			timeout_minutes INT NOT NULL DEFAULT 3,
			expires_at DATETIME NOT NULL,
			status VARCHAR(24) NOT NULL DEFAULT 'pending',
			created_by_ip VARCHAR(45) NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			resolved_at DATETIME NULL,
			PRIMARY KEY (id),
			KEY idx_status_exp (status, expires_at)
		) {$charset};" );

		// Always seed loopback anti-lockout rules.
		self::upsert_ip( '127.0.0.1/32', 'allow', 'admin_guard', 'Local loopback anti-lockout', null );
		self::upsert_ip( '::1/128', 'allow', 'admin_guard', 'IPv6 loopback anti-lockout', null );
	}

	public static function drop_all(): void {
		global $wpdb;
		$wpdb->query( 'DROP TABLE IF EXISTS ' . self::events_table() );
		$wpdb->query( 'DROP TABLE IF EXISTS ' . self::ip_rules_table() );
		$wpdb->query( 'DROP TABLE IF EXISTS ' . self::pending_table() );
	}

	public static function log_event( array $ev ): void {
		global $wpdb;
		$wpdb->insert(
			self::events_table(),
			array(
				'created_at'   => gmdate( 'Y-m-d H:i:s' ),
				'layer'        => sanitize_text_field( $ev['layer'] ?? 'php' ),
				'client_ip'    => sanitize_text_field( $ev['client_ip'] ?? '' ),
				'country_code' => strtoupper( sanitize_text_field( $ev['country_code'] ?? '' ) ),
				'method'       => sanitize_text_field( $ev['method'] ?? 'GET' ),
				'uri'          => substr( sanitize_text_field( $ev['uri'] ?? '' ), 0, 500 ),
				'user_agent'   => substr( sanitize_text_field( $ev['user_agent'] ?? '' ), 0, 250 ),
				'rule_id'      => sanitize_text_field( $ev['rule_id'] ?? '' ),
				'rule_msg'     => substr( sanitize_text_field( $ev['rule_msg'] ?? '' ), 0, 250 ),
				'action'       => sanitize_text_field( $ev['action'] ?? 'block_403' ),
			)
		);
	}

	public static function list_events( int $limit = 100, string $action = '' ): array {
		global $wpdb;
		$tbl   = self::events_table();
		$limit = max( 1, min( 500, $limit ) );
		if ( '' !== $action ) {
			return (array) $wpdb->get_results(
				$wpdb->prepare( "SELECT * FROM {$tbl} WHERE action = %s ORDER BY id DESC LIMIT %d", $action, $limit ),
				ARRAY_A
			);
		}
		return (array) $wpdb->get_results(
			$wpdb->prepare( "SELECT * FROM {$tbl} ORDER BY id DESC LIMIT %d", $limit ),
			ARRAY_A
		);
	}

	public static function get_stats(): array {
		global $wpdb;
		$tbl = self::events_table();
		$ips = self::ip_rules_table();
		$now = gmdate( 'Y-m-d H:i:s' );

		return array(
			'total_blocked'   => (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$tbl} WHERE action IN ('block_403','drop_silent','rate_limit','xdp_drop')" ),
			'geo_blocked'     => (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$tbl} WHERE rule_id LIKE 'GEO-%' AND action IN ('block_403','drop_silent','xdp_drop')" ),
			'pow_challenged'  => (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$tbl} WHERE action = 'challenge_pow'" ),
			'active_bans'     => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$ips} WHERE list_type = 'ban' AND (expires_at IS NULL OR expires_at > %s)", $now ) ),
			'active_allows'   => (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$ips} WHERE list_type = 'allow'" ),
			'top_countries'   => (array) $wpdb->get_results( "SELECT country_code, COUNT(*) AS cnt FROM {$tbl} WHERE country_code != '' AND action != 'allow' GROUP BY country_code ORDER BY cnt DESC LIMIT 10", ARRAY_A ),
			'top_attack_uris' => (array) $wpdb->get_results( "SELECT uri, COUNT(*) AS cnt FROM {$tbl} WHERE uri != '' AND action != 'allow' GROUP BY uri ORDER BY cnt DESC LIMIT 10", ARRAY_A ),
		);
	}

	public static function upsert_ip( string $cidr, string $list_type, string $source, string $reason, ?string $expires_at ): void {
		global $wpdb;
		$tbl  = self::ip_rules_table();
		$cidr = trim( $cidr );
		if ( '' === $cidr ) {
			return;
		}
		if ( false === strpos( $cidr, '/' ) ) {
			$cidr .= ( false !== strpos( $cidr, ':' ) ) ? '/128' : '/32';
		}
		$wpdb->query(
			$wpdb->prepare(
				"INSERT INTO {$tbl} (cidr, list_type, source, reason, expires_at, created_at)
				 VALUES (%s, %s, %s, %s, %s, %s)
				 ON DUPLICATE KEY UPDATE source = VALUES(source), reason = VALUES(reason), expires_at = VALUES(expires_at)",
				$cidr,
				$list_type,
				$source,
				substr( $reason, 0, 250 ),
				$expires_at,
				gmdate( 'Y-m-d H:i:s' )
			)
		);
	}

	public static function delete_ip( int $id ): void {
		global $wpdb;
		$wpdb->delete( self::ip_rules_table(), array( 'id' => $id ), array( '%d' ) );
	}

	public static function list_ips( string $list_type = '' ): array {
		global $wpdb;
		$tbl = self::ip_rules_table();
		$now = gmdate( 'Y-m-d H:i:s' );
		if ( '' !== $list_type ) {
			return (array) $wpdb->get_results(
				$wpdb->prepare(
					"SELECT * FROM {$tbl} WHERE list_type = %s AND (expires_at IS NULL OR expires_at > %s) ORDER BY id DESC",
					$list_type,
					$now
				),
				ARRAY_A
			);
		}
		return (array) $wpdb->get_results(
			$wpdb->prepare(
				"SELECT * FROM {$tbl} WHERE (expires_at IS NULL OR expires_at > %s) ORDER BY id DESC",
				$now
			),
			ARRAY_A
		);
	}

	public static function replace_all_ips( array $entries ): void {
		global $wpdb;
		$tbl = self::ip_rules_table();
		$wpdb->query( "DELETE FROM {$tbl}" );
		foreach ( $entries as $e ) {
			self::upsert_ip(
				(string) ( $e['cidr'] ?? '' ),
				(string) ( $e['list_type'] ?? 'allow' ),
				(string) ( $e['source'] ?? 'rollback' ),
				(string) ( $e['reason'] ?? '' ),
				! empty( $e['expires_at'] ) ? (string) $e['expires_at'] : null
			);
		}
	}

	public static function prune_old_events( int $days = 30 ): void {
		global $wpdb;
		$tbl    = self::events_table();
		$cutoff = gmdate( 'Y-m-d H:i:s', time() - ( max( 1, $days ) * DAY_IN_SECONDS ) );
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$tbl} WHERE created_at < %s", $cutoff ) );
	}
}
