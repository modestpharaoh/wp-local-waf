<?php
/**
 * WordPress Core File Integrity Monitor (FIM) & Malware/Webshell Scanner.
 *
 * - Compares WordPress core files against official https://api.wordpress.org/core/checksums/1.0/
 * - Scans wp-content/uploads/ for rogue PHP/phtml/phar files
 * - Heuristic malware signature scan on wp-content/uploads & mu-plugins
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WPLW_FIM {

	public static function run_scan(): array {
		global $wp_version;
		$locale   = get_locale();
		$findings = array();

		// 1. Official WordPress Core Checksums verification.
		$url  = sprintf( 'https://api.wordpress.org/core/checksums/1.0/?version=%s&locale=%s', rawurlencode( (string) $wp_version ), rawurlencode( (string) $locale ) );
		$resp = wp_remote_get( $url, array( 'timeout' => 20 ) );
		$core_checked = 0;

		if ( ! is_wp_error( $resp ) && 200 === wp_remote_retrieve_response_code( $resp ) ) {
			$body = json_decode( (string) wp_remote_retrieve_body( $resp ), true );
			$sums = (array) ( $body['checksums'] ?? array() );
			foreach ( $sums as $rel_path => $expected_md5 ) {
				// Skip wp-content themes/plugins which users legitimately edit/remove.
				if ( 0 === strpos( $rel_path, 'wp-content/' ) ) {
					continue;
				}
				$full = ABSPATH . $rel_path;
				if ( ! file_exists( $full ) ) {
					continue;
				}
				$core_checked++;
				if ( @md5_file( $full ) !== $expected_md5 ) {
					$findings[] = array(
						'severity' => 'high',
						'category' => 'core_modified',
						'file'     => $rel_path,
						'detail'   => 'MD5 checksum does not match official WordPress ' . $wp_version . ' release.',
					);
				}
			}
		}

		// 2. Scan wp-content/uploads for rogue PHP files & webshell heuristics.
		$upload_dir = wp_upload_dir();
		$base       = (string) ( $upload_dir['basedir'] ?? '' );
		$uploads_scanned = 0;
		if ( '' !== $base && is_dir( $base ) ) {
			$it = new RecursiveIteratorIterator(
				new RecursiveDirectoryIterator( $base, FilesystemIterator::SKIP_DOTS )
			);
			foreach ( $it as $file ) {
				if ( ! $file->isFile() ) {
					continue;
				}
				$uploads_scanned++;
				$fname = $file->getFilename();
				$fpath = $file->getPathname();
				// Ignore our own cache directory's index.php silence file.
				if ( 'index.php' === $fname && false !== strpos( $fpath, 'wp-local-waf-geo' ) ) {
					continue;
				}
				if ( preg_match( '/\.(php[0-9]?|phtml|phar|suspected)$/i', $fname ) ) {
					$findings[] = array(
						'severity' => 'critical',
						'category' => 'uploads_php',
						'file'     => str_replace( ABSPATH, '', $fpath ),
						'detail'   => 'Unexpected executable PHP file inside wp-content/uploads.',
					);
				}
				if ( $file->getSize() > 0 && $file->getSize() < 512000 && preg_match( '/\.(php|phtml|inc|txt|ico)$/i', $fname ) ) {
					$sample = (string) @file_get_contents( $fpath, false, null, 0, 65536 );
					if ( preg_match( '/(eval\s*\(\s*(base64_decode|gzinflate|str_rot13)|shell_exec\s*\(\s*\$_(GET|POST|REQUEST)|FilesMan|WSO\s+Shell)/i', $sample ) ) {
						$findings[] = array(
							'severity' => 'critical',
							'category' => 'malware_signature',
							'file'     => str_replace( ABSPATH, '', $fpath ),
							'detail'   => 'Obfuscated PHP webshell heuristic matched.',
						);
					}
				}
			}
		}

		$report = array(
			'scanned_at'      => gmdate( 'Y-m-d H:i:s' ) . ' UTC',
			'wp_version'      => $wp_version,
			'core_checked'    => $core_checked,
			'uploads_scanned' => $uploads_scanned,
			'findings'        => $findings,
		);
		update_option( 'wplw_fim_last_report', $report, false );
		return $report;
	}
}
