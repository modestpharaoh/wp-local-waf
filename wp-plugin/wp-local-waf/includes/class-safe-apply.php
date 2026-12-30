<?php
/**
 * Timed Auto-Rollback ("Safe Apply" / Dead-Man's Switch) for WordPress.
 *
 * Before applying high-risk Geo/IP changes, snapshots settings + IP lists into the WP database
 * with an N-minute deadline. `enforce_expired_rollbacks()` runs BEFORE firewall checks on EVERY
 * request — so if the admin accidentally blocks their own country and cannot click "Confirm",
 * refreshing after N minutes automatically reverts the change and restores access!
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WPLW_Safe_Apply {

	public static function begin( string $change_type, string $description, int $timeout_minutes, string $admin_ip ): string {
		global $wpdb;
		$timeout_minutes = max( 1, min( 60, $timeout_minutes ) );
		$id              = wp_generate_uuid4();

		$snapshot = array(
			'settings'   => get_option( 'wplw_settings', array() ),
			'ip_entries' => WPLW_Database::list_ips(),
		);

		$now     = time();
		$expires = gmdate( 'Y-m-d H:i:s', $now + ( $timeout_minutes * 60 ) );

		$wpdb->insert(
			WPLW_Database::pending_table(),
			array(
				'id'              => $id,
				'change_type'     => $change_type,
				'description'     => substr( $description, 0, 250 ),
				'snapshot_json'   => wp_json_encode( $snapshot ),
				'timeout_minutes' => $timeout_minutes,
				'expires_at'      => $expires,
				'status'          => 'pending',
				'created_by_ip'   => $admin_ip,
				'created_at'      => gmdate( 'Y-m-d H:i:s', $now ),
			)
		);
		return $id;
	}

	public static function list_pending(): array {
		global $wpdb;
		$tbl = WPLW_Database::pending_table();
		return (array) $wpdb->get_results(
			"SELECT * FROM {$tbl} WHERE status = 'pending' ORDER BY created_at DESC",
			ARRAY_A
		);
	}

	public static function confirm( string $id ): bool {
		global $wpdb;
		$updated = $wpdb->update(
			WPLW_Database::pending_table(),
			array(
				'status'      => 'confirmed',
				'resolved_at' => gmdate( 'Y-m-d H:i:s' ),
			),
			array(
				'id'     => $id,
				'status' => 'pending',
			)
		);
		return (bool) $updated;
	}

	public static function rollback( string $id ): bool {
		global $wpdb;
		$tbl = WPLW_Database::pending_table();
		$row = $wpdb->get_row(
			$wpdb->prepare( "SELECT * FROM {$tbl} WHERE id = %s AND status = 'pending'", $id ),
			ARRAY_A
		);
		if ( ! $row ) {
			return false;
		}

		$snap = json_decode( (string) $row['snapshot_json'], true );
		if ( is_array( $snap ) ) {
			if ( isset( $snap['settings'] ) && is_array( $snap['settings'] ) ) {
				update_option( 'wplw_settings', $snap['settings'], false );
				WPLW_GeoIP::sync_htaccess( $snap['settings'] );
			}
			if ( isset( $snap['ip_entries'] ) && is_array( $snap['ip_entries'] ) ) {
				WPLW_Database::replace_all_ips( $snap['ip_entries'] );
			}
			// If connected to local Go + eBPF/XDP daemon, push rolled-back state too!
			if ( class_exists( 'WPLW_Daemon_Bridge' ) ) {
				$restored = (array) ( $snap['settings'] ?? array() );
				WPLW_Daemon_Bridge::push_geo_policy( $restored, false, 0 );
				WPLW_Daemon_Bridge::push_kernel_scope(
					! empty( $restored['kernel_block_all_ports'] ),
					! isset( $restored['kernel_exempt_ssh'] ) || ! empty( $restored['kernel_exempt_ssh'] ),
					false,
					0
				);
			}
		}

		$wpdb->update(
			$tbl,
			array(
				'status'      => 'rolled_back',
				'resolved_at' => gmdate( 'Y-m-d H:i:s' ),
			),
			array( 'id' => $id )
		);

		WPLW_Database::log_event( array(
			'layer'     => 'php',
			'client_ip' => (string) $row['created_by_ip'],
			'rule_id'   => 'SAFE-APPLY-ROLLBACK',
			'rule_msg'  => 'Auto-rolled back unconfirmed change: ' . $row['description'],
			'action'    => 'monitor',
		) );

		return true;
	}

	/**
	 * Must run BEFORE firewall inspection on every request so expired unconfirmed rules
	 * automatically unlock the site even without external cron!
	 */
	public static function enforce_expired_rollbacks(): int {
		global $wpdb;
		$tbl = WPLW_Database::pending_table();
		$now = gmdate( 'Y-m-d H:i:s' );

		$expired = (array) $wpdb->get_col(
			$wpdb->prepare(
				"SELECT id FROM {$tbl} WHERE status = 'pending' AND expires_at <= %s ORDER BY created_at ASC",
				$now
			)
		);
		$count = 0;
		foreach ( $expired as $id ) {
			if ( self::rollback( (string) $id ) ) {
				$count++;
			}
		}
		return $count;
	}
}
