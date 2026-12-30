<?php
/**
 * Optional Hybrid "Kernel eBPF / XDP Turbo Mode" Connector.
 *
 * Connects the WordPress plugin to the local Go + eBPF/XDP `wp-local-waf` daemon
 * (e.g., http://127.0.0.1:8443) so Country Blocking rules and IP Bans configured inside
 * WordPress Admin automatically sync down into the Linux kernel eBPF/XDP LPM_TRIE maps!
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WPLW_Daemon_Bridge {

	public static function login_and_get_token( string $base_url, string $username, string $password, string $totp = '' ): array {
		$url  = trailingslashit( trim( $base_url ) ) . 'api/v1/auth/login';
		$resp = wp_remote_post( $url, array(
			'timeout' => 10,
			'headers' => array( 'Content-Type' => 'application/json' ),
			'body'    => wp_json_encode( array(
				'username'  => $username,
				'password'  => $password,
				'totp_code' => $totp,
			) ),
		) );
		if ( is_wp_error( $resp ) ) {
			return array( 'ok' => false, 'error' => $resp->get_error_message() );
		}
		$code = wp_remote_retrieve_response_code( $resp );
		$data = json_decode( (string) wp_remote_retrieve_body( $resp ), true );
		if ( 200 !== $code || empty( $data['token'] ) ) {
			return array( 'ok' => false, 'error' => (string) ( $data['error'] ?? "HTTP {$code}" ) );
		}
		return array( 'ok' => true, 'token' => (string) $data['token'] );
	}

	public static function fetch_status(): ?array {
		$settings = WPLW_Firewall::settings();
		if ( empty( $settings['daemon_enabled'] ) || empty( $settings['daemon_url'] ) || empty( $settings['daemon_token'] ) ) {
			return null;
		}
		$url  = trailingslashit( $settings['daemon_url'] ) . 'api/v1/status';
		$resp = wp_remote_get( $url, array(
			'timeout' => 5,
			'headers' => array( 'Authorization' => 'Bearer ' . $settings['daemon_token'] ),
		) );
		if ( is_wp_error( $resp ) || 200 !== wp_remote_retrieve_response_code( $resp ) ) {
			return null;
		}
		$data = json_decode( (string) wp_remote_retrieve_body( $resp ), true );
		return is_array( $data ) ? $data : null;
	}

	public static function push_geo_policy( array $settings, bool $safe_apply, int $safe_minutes ): array {
		if ( empty( $settings['daemon_enabled'] ) || empty( $settings['daemon_url'] ) || empty( $settings['daemon_token'] ) ) {
			return array( 'synced' => false );
		}
		$rules = array();
		foreach ( (array) ( $settings['geo_rules'] ?? array() ) as $cc => $act ) {
			if ( '' !== $act && 'default' !== $act ) {
				$rules[] = array(
					'site_id'      => 0,
					'country_code' => strtoupper( (string) $cc ),
					'scope_path'   => '',
					'action'       => (string) $act,
					'enabled'      => true,
				);
			}
		}
		$url  = trailingslashit( $settings['daemon_url'] ) . 'api/v1/geo/policy';
		$resp = wp_remote_request( $url, array(
			'method'  => 'PUT',
			'timeout' => 10,
			'headers' => array(
				'Content-Type'  => 'application/json',
				'Authorization' => 'Bearer ' . $settings['daemon_token'],
			),
			'body'    => wp_json_encode( array(
				'global_geo_mode'    => (string) ( $settings['geo_mode'] ?? 'blocklist' ),
				'rules'              => $rules,
				'safe_apply_enabled' => $safe_apply,
				'safe_apply_minutes' => $safe_minutes,
				'force_self_lockout' => true,
			) ),
		) );
		if ( is_wp_error( $resp ) ) {
			return array( 'synced' => false, 'error' => $resp->get_error_message() );
		}
		$code = wp_remote_retrieve_response_code( $resp );
		return array( 'synced' => ( 200 === $code ), 'status' => $code );
	}

	public static function push_ip_ban( string $ip, int $ttl_minutes, string $reason ): void {
		$settings = WPLW_Firewall::settings();
		if ( empty( $settings['daemon_enabled'] ) || empty( $settings['daemon_url'] ) || empty( $settings['daemon_token'] ) ) {
			return;
		}
		$url = trailingslashit( $settings['daemon_url'] ) . 'api/v1/ip-lists';
		wp_remote_post( $url, array(
			'timeout'  => 4,
			'blocking' => false,
			'headers'  => array(
				'Content-Type'  => 'application/json',
				'Authorization' => 'Bearer ' . $settings['daemon_token'],
			),
			'body'     => wp_json_encode( array(
				'cidr'        => $ip,
				'list_type'   => 'ban',
				'reason'      => $reason,
				'ttl_minutes' => $ttl_minutes,
			) ),
		) );
	}

	public static function push_kernel_scope( bool $block_all_ports, bool $exempt_ssh, bool $safe_apply, int $safe_minutes ): array {
		$settings = WPLW_Firewall::settings();
		if ( empty( $settings['daemon_enabled'] ) || empty( $settings['daemon_url'] ) || empty( $settings['daemon_token'] ) ) {
			return array( 'ok' => false, 'error' => 'Kernel daemon is not connected.' );
		}
		$url  = trailingslashit( $settings['daemon_url'] ) . 'api/v1/kernel/scope';
		$resp = wp_remote_request( $url, array(
			'method'  => 'PUT',
			'timeout' => 10,
			'headers' => array(
				'Content-Type'  => 'application/json',
				'Authorization' => 'Bearer ' . $settings['daemon_token'],
			),
			'body'    => wp_json_encode( array(
				'block_all_ports'    => $block_all_ports,
				'exempt_ssh'         => $exempt_ssh,
				'safe_apply_enabled' => $safe_apply,
				'safe_apply_minutes' => $safe_minutes,
			) ),
		) );
		if ( is_wp_error( $resp ) ) {
			return array( 'ok' => false, 'error' => $resp->get_error_message() );
		}
		$code = wp_remote_retrieve_response_code( $resp );
		$data = json_decode( (string) wp_remote_retrieve_body( $resp ), true );
		if ( 200 !== $code ) {
			return array( 'ok' => false, 'error' => (string) ( $data['error'] ?? "HTTP {$code}" ) );
		}
		return array( 'ok' => true, 'data' => $data );
	}

	public static function trigger_daemon_geo_sync(): array {
		$settings = WPLW_Firewall::settings();
		if ( empty( $settings['daemon_enabled'] ) || empty( $settings['daemon_url'] ) || empty( $settings['daemon_token'] ) ) {
			return array( 'ok' => false, 'error' => 'Daemon not connected' );
		}
		$url  = trailingslashit( $settings['daemon_url'] ) . 'api/v1/geo/sync';
		$resp = wp_remote_post( $url, array(
			'timeout' => 60,
			'headers' => array(
				'Content-Type'  => 'application/json',
				'Authorization' => 'Bearer ' . $settings['daemon_token'],
			),
			'body'    => '{}',
		) );
		if ( is_wp_error( $resp ) ) {
			return array( 'ok' => false, 'error' => $resp->get_error_message() );
		}
		return array( 'ok' => 200 === wp_remote_retrieve_response_code( $resp ) );
	}
}
