<?php
/**
 * Plugin Name:       WP-Local-WAF
 * Plugin URI:        https://github.com/modestpharaoh/wp-local-waf
 * Description:       Self-hosted WordPress WAF with automated Country IP blocking, Timed Auto-Rollback ("Safe Apply"), OWASP & WP Virtual Patching, JS PoW Bot Challenge, Core FIM/Malware Scanner, and optional Linux Kernel eBPF/XDP daemon acceleration.
 * Version:           1.1.0
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * Author:            WP-Local-WAF
 * License:           MIT
 * Text Domain:       wp-local-waf
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'WPLW_VERSION', '1.1.0' );
define( 'WPLW_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
define( 'WPLW_PLUGIN_URL', plugin_dir_url( __FILE__ ) );

require_once WPLW_PLUGIN_DIR . 'includes/class-database.php';
require_once WPLW_PLUGIN_DIR . 'includes/class-countries.php';
require_once WPLW_PLUGIN_DIR . 'includes/class-geoip.php';
require_once WPLW_PLUGIN_DIR . 'includes/class-safe-apply.php';
require_once WPLW_PLUGIN_DIR . 'includes/class-daemon-bridge.php';
require_once WPLW_PLUGIN_DIR . 'includes/class-firewall.php';
require_once WPLW_PLUGIN_DIR . 'includes/class-fim.php';
require_once WPLW_PLUGIN_DIR . 'includes/class-admin.php';

// Activation: create tables, seed defaults, schedule daily Country IP auto-update & log pruning.
register_activation_hook( __FILE__, static function () {
	WPLW_Database::install();
	if ( false === get_option( 'wplw_settings', false ) ) {
		add_option( 'wplw_settings', WPLW_Firewall::default_settings(), '', false );
	}
	if ( ! wp_next_scheduled( 'wplw_daily_geo_sync' ) ) {
		wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'wplw_daily_geo_sync' );
	}
	if ( ! wp_next_scheduled( 'wplw_daily_maintenance' ) ) {
		wp_schedule_event( time() + ( 2 * HOUR_IN_SECONDS ), 'daily', 'wplw_daily_maintenance' );
	}
} );

// Deactivation: clear cron hooks & clean up any .htaccess markers cleanly.
register_deactivation_hook( __FILE__, static function () {
	wp_clear_scheduled_hook( 'wplw_daily_geo_sync' );
	wp_clear_scheduled_hook( 'wplw_daily_maintenance' );
	$settings                  = WPLW_Firewall::settings();
	$settings['sync_htaccess'] = false;
	WPLW_GeoIP::sync_htaccess( $settings );
} );

// Scheduled WP-Cron jobs.
add_action( 'wplw_daily_geo_sync', static function () {
	WPLW_GeoIP::sync_countries();
} );

add_action( 'wplw_daily_maintenance', static function () {
	WPLW_Safe_Apply::enforce_expired_rollbacks();
	WPLW_Database::prune_old_events( 30 );
} );

// Boot firewall at earliest WordPress plugin hook.
add_action( 'plugins_loaded', array( 'WPLW_Firewall', 'inspect_request' ), 1 );
add_filter( 'authenticate', array( 'WPLW_Firewall', 'on_authenticate' ), 20, 2 );
add_action( 'wp_login_failed', array( 'WPLW_Firewall', 'on_login_failed' ), 10, 1 );

// Boot Admin Dashboard.
if ( is_admin() ) {
	WPLW_Admin::init();
}
