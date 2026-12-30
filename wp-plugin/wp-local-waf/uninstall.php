<?php
/**
 * Clean uninstall routine for WP-Local-WAF.
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

require_once plugin_dir_path( __FILE__ ) . 'includes/class-database.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/class-geoip.php';

WPLW_Database::drop_all();
delete_option( 'wplw_settings' );
delete_option( 'wplw_geo_meta' );
delete_option( 'wplw_fim_last_report' );

wp_clear_scheduled_hook( 'wplw_daily_geo_sync' );
wp_clear_scheduled_hook( 'wplw_daily_maintenance' );

// Remove cached GeoIP files.
$dir = WPLW_GeoIP::cache_dir();
if ( is_dir( $dir ) ) {
	foreach ( glob( $dir . '/*' ) ?: array() as $f ) {
		if ( is_file( $f ) ) {
			@unlink( $f );
		}
	}
	@rmdir( $dir );
}
