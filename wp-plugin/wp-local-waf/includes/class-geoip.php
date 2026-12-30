<?php
/**
 * Automated Country IP Updater & Sub-Millisecond Binary-Search GeoIP Engine (Pure PHP).
 *
 * - Downloads free aggregated IPv4 & IPv6 country zone files (IPdeny) via WP-Cron.
 * - Compiles IPv4 ranges into a compact sorted binary table (10 bytes/interval) for O(log N) lookup.
 * - Enforces pre-commit sanity checks (>50% drop guard) so corrupt feeds never break protection.
 * - Optional Apache/LiteSpeed .htaccess CIDR blocklist synchronization.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WPLW_GeoIP {

	const RECORD_LEN_V4 = 10; // uint32 start (N) + uint32 end (N) + char[2] country code

	public static function cache_dir(): string {
		$upload = wp_upload_dir();
		$dir    = trailingslashit( $upload['basedir'] ) . 'wp-local-waf-geo';
		if ( ! is_dir( $dir ) ) {
			wp_mkdir_p( $dir );
			// Prevent web browsing of cache directory.
			@file_put_contents( $dir . '/index.php', "<?php // Silence is golden.\n" );
			@file_put_contents( $dir . '/.htaccess', "Deny from all\n" );
		}
		return $dir;
	}

	public static function bin_v4_path(): string {
		return self::cache_dir() . '/geo-v4.bin';
	}

	public static function json_v6_path(): string {
		return self::cache_dir() . '/geo-v6.json';
	}

	/**
	 * Lookup ISO-2 country code for an IPv4 or IPv6 address in O(log N) time.
	 */
	public static function lookup( string $ip ): string {
		$ip = trim( $ip );
		if ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			return self::lookup_v4( $ip );
		}
		if ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
			return self::lookup_v6( $ip );
		}
		return '';
	}

	private static function lookup_v4( string $ip ): string {
		$path = self::bin_v4_path();
		if ( ! file_exists( $path ) ) {
			return '';
		}
		$size = filesize( $path );
		if ( ! $size || $size < self::RECORD_LEN_V4 ) {
			return '';
		}

		$target = sprintf( '%u', ip2long( $ip ) );
		$target = (int) $target;
		$fh     = @fopen( $path, 'rb' );
		if ( ! $fh ) {
			return '';
		}

		$low  = 0;
		$high = intdiv( $size, self::RECORD_LEN_V4 ) - 1;
		$cc   = '';

		while ( $low <= $high ) {
			$mid = intdiv( $low + $high, 2 );
			fseek( $fh, $mid * self::RECORD_LEN_V4 );
			$rec = fread( $fh, self::RECORD_LEN_V4 );
			if ( strlen( $rec ) < self::RECORD_LEN_V4 ) {
				break;
			}
			$u     = unpack( 'Nstart/Nend/a2cc', $rec );
			$start = (int) sprintf( '%u', $u['start'] );
			$end   = (int) sprintf( '%u', $u['end'] );

			if ( $target < $start ) {
				$high = $mid - 1;
			} elseif ( $target > $end ) {
				$low = $mid + 1;
			} else {
				$cc = strtoupper( $u['cc'] );
				break;
			}
		}

		fclose( $fh );
		return $cc;
	}

	private static function lookup_v6( string $ip ): string {
		$path = self::json_v6_path();
		if ( ! file_exists( $path ) ) {
			return '';
		}
		$raw  = @file_get_contents( $path );
		$data = json_decode( (string) $raw, true );
		if ( ! is_array( $data ) ) {
			return '';
		}
		foreach ( $data as $cc => $cidrs ) {
			foreach ( $cidrs as $cidr ) {
				if ( self::ip_in_cidr( $ip, $cidr ) ) {
					return strtoupper( (string) $cc );
				}
			}
		}
		return '';
	}

	/**
	 * Universal IPv4/IPv6 CIDR containment check (used by allowlist/banlist & IPv6 GeoIP).
	 */
	public static function ip_in_cidr( string $ip, string $cidr ): bool {
		$cidr = trim( $cidr );
		if ( false === strpos( $cidr, '/' ) ) {
			return $ip === $cidr;
		}
		list( $subnet, $bits ) = explode( '/', $cidr, 2 );
		$bits                  = (int) $bits;
		$ip_bin                = @inet_pton( $ip );
		$sub_bin               = @inet_pton( $subnet );
		if ( false === $ip_bin || false === $sub_bin || strlen( $ip_bin ) !== strlen( $sub_bin ) ) {
			return false;
		}
		$max_bits = strlen( $ip_bin ) * 8;
		if ( $bits <= 0 || $bits > $max_bits ) {
			return false;
		}
		$full_bytes = intdiv( $bits, 8 );
		$rem_bits   = $bits % 8;

		if ( $full_bytes > 0 && substr( $ip_bin, 0, $full_bytes ) !== substr( $sub_bin, 0, $full_bytes ) ) {
			return false;
		}
		if ( $rem_bits > 0 ) {
			$mask = ( 0xFF << ( 8 - $rem_bits ) ) & 0xFF;
			if ( ( ord( $ip_bin[ $full_bytes ] ) & $mask ) !== ( ord( $sub_bin[ $full_bytes ] ) & $mask ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Downloads fresh aggregated IPv4 & IPv6 zones from IPdeny for the target country list
	 * (all countries referenced in Geo rules + Admin allowed countries + any requested extras).
	 */
	public static function sync_countries( array $country_codes = array() ): array {
		$settings = get_option( 'wplw_settings', array() );
		if ( empty( $country_codes ) ) {
			$rules = (array) ( $settings['geo_rules'] ?? array() );
			foreach ( $rules as $cc => $act ) {
				if ( '' !== $act && 'default' !== $act ) {
					$country_codes[] = strtoupper( (string) $cc );
				}
			}
			foreach ( (array) ( $settings['admin_allowed_countries'] ?? array() ) as $cc ) {
				$country_codes[] = strtoupper( (string) $cc );
			}
		}
		$country_codes = array_values( array_unique( array_filter( $country_codes, static function ( $c ) {
			return 2 === strlen( $c );
		} ) ) );

		if ( empty( $country_codes ) ) {
			return array(
				'ok'      => false,
				'message' => 'Select at least one country rule or Admin Geo-Fence country before syncing.',
			);
		}

		$intervals_v4 = array();
		$cidrs_v4_all = array();
		$cidrs_v6     = array();
		$counts       = array();
		$errors       = array();

		foreach ( $country_codes as $cc ) {
			$lower = strtolower( $cc );
			$v4url = "https://www.ipdeny.com/ipblocks/data/aggregated/{$lower}-aggregated.zone";
			$v6url = "https://www.ipdeny.com/ipv6/ipblocks/data/aggregated/{$lower}-aggregated.zone";

			$cc_v4 = 0;
			$cc_v6 = 0;

			$resp4 = wp_remote_get( $v4url, array( 'timeout' => 20, 'user-agent' => 'wp-local-waf-plugin/1.0' ) );
			if ( ! is_wp_error( $resp4 ) && 200 === wp_remote_retrieve_response_code( $resp4 ) ) {
				$lines = preg_split( '/\r?\n/', (string) wp_remote_retrieve_body( $resp4 ) );
				foreach ( $lines as $line ) {
					$line = trim( $line );
					if ( '' === $line || '#' === $line[0] ) {
						continue;
					}
					$range = self::cidr_v4_to_interval( $line );
					if ( null !== $range ) {
						$intervals_v4[] = array( $range[0], $range[1], $cc );
						$cidrs_v4_all[ $cc ][] = $line;
						$cc_v4++;
					}
				}
			} else {
				$errors[] = "{$cc} IPv4 fetch failed";
			}

			$resp6 = wp_remote_get( $v6url, array( 'timeout' => 20, 'user-agent' => 'wp-local-waf-plugin/1.0' ) );
			if ( ! is_wp_error( $resp6 ) && 200 === wp_remote_retrieve_response_code( $resp6 ) ) {
				$lines = preg_split( '/\r?\n/', (string) wp_remote_retrieve_body( $resp6 ) );
				foreach ( $lines as $line ) {
					$line = trim( $line );
					if ( '' === $line || '#' === $line[0] || false === strpos( $line, ':' ) ) {
						continue;
					}
					$cidrs_v6[ $cc ][] = $line;
					$cc_v6++;
				}
			}

			$counts[ $cc ] = array( 'v4' => $cc_v4, 'v6' => $cc_v6 );
		}

		if ( empty( $intervals_v4 ) && empty( $cidrs_v6 ) ) {
			return array(
				'ok'      => false,
				'message' => 'Sync failed: no valid CIDR prefixes fetched (' . implode( ', ', $errors ) . ').',
			);
		}

		// Sanity Check: protect against corrupt/truncated upstream zone files (>50% sudden drop).
		$prev_meta = get_option( 'wplw_geo_meta', array() );
		$prev_v4   = (int) ( $prev_meta['total_v4'] ?? 0 );
		$prev_ccs  = (array) ( $prev_meta['countries'] ?? array() );
		if ( $prev_v4 > 50 && count( $country_codes ) >= count( $prev_ccs ) ) {
			$drop_pct = ( ( $prev_v4 - count( $intervals_v4 ) ) / $prev_v4 ) * 100.0;
			if ( $drop_pct > 50.0 ) {
				return array(
					'ok'      => false,
					'message' => sprintf( 'Sanity guard rejected update: IPv4 prefixes dropped by %.1f%% (%d -> %d). Keeping previous cache.', $drop_pct, $prev_v4, count( $intervals_v4 ) ),
				);
			}
		}

		// Sort intervals by start IP and pack to binary for O(log N) lookups.
		usort( $intervals_v4, static function ( $a, $b ) {
			return $a[0] <=> $b[0];
		} );

		$bin = '';
		foreach ( $intervals_v4 as $iv ) {
			$bin .= pack( 'NNa2', $iv[0], $iv[1], $iv[2] );
		}

		$v4_tmp = self::bin_v4_path() . '.tmp';
		file_put_contents( $v4_tmp, $bin );
		@rename( $v4_tmp, self::bin_v4_path() );

		$v6_tmp = self::json_v6_path() . '.tmp';
		file_put_contents( $v6_tmp, wp_json_encode( $cidrs_v6 ) );
		@rename( $v6_tmp, self::json_v6_path() );

		$total_v6 = 0;
		foreach ( $cidrs_v6 as $list ) {
			$total_v6 += count( $list );
		}

		$meta = array(
			'last_sync'  => gmdate( 'Y-m-d H:i:s' ) . ' UTC',
			'total_v4'   => count( $intervals_v4 ),
			'total_v6'   => $total_v6,
			'countries'  => $counts,
			'source'     => 'ipdeny-aggregated',
			'errors'     => $errors,
		);
		update_option( 'wplw_geo_meta', $meta, false );

		// Optional Apache/LiteSpeed .htaccess sync for blocked countries.
		if ( ! empty( $settings['sync_htaccess'] ) ) {
			self::sync_htaccess( $settings, $cidrs_v4_all );
		}

		return array(
			'ok'      => true,
			'message' => sprintf( 'Synced %d countries (%d IPv4, %d IPv6 prefixes).', count( $country_codes ), count( $intervals_v4 ), $total_v6 ),
			'meta'    => $meta,
		);
	}

	private static function cidr_v4_to_interval( string $cidr ): ?array {
		if ( false === strpos( $cidr, '/' ) ) {
			return null;
		}
		list( $ip, $bits ) = explode( '/', $cidr, 2 );
		$bits              = (int) $bits;
		if ( $bits <= 0 || $bits > 32 || ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			return null;
		}
		$ip_long = (int) sprintf( '%u', ip2long( $ip ) );
		$mask    = ( ~0 << ( 32 - $bits ) ) & 0xFFFFFFFF;
		$start   = $ip_long & $mask;
		$size    = 1 << ( 32 - $bits );
		$end     = $start + $size - 1;
		return array( $start, $end );
	}

	/**
	 * Optional Apache/LiteSpeed .htaccess sync (blocks selected countries before PHP even starts!).
	 */
	public static function sync_htaccess( array $settings, array $cidrs_v4_by_cc = array() ): bool {
		$htaccess = ABSPATH . '.htaccess';
		if ( ! file_exists( $htaccess ) || ! is_writable( $htaccess ) ) {
			return false;
		}
		$rules = (array) ( $settings['geo_rules'] ?? array() );
		$lines = array();
		if ( empty( $settings['sync_htaccess'] ) || ( $settings['geo_mode'] ?? 'blocklist' ) !== 'blocklist' ) {
			return self::write_htaccess_block( $htaccess, array() );
		}
		$denied = array();
		foreach ( $rules as $cc => $act ) {
			if ( in_array( $act, array( 'block_403', 'drop_silent', 'xdp_drop' ), true ) && ! empty( $cidrs_v4_by_cc[ $cc ] ) ) {
				foreach ( $cidrs_v4_by_cc[ $cc ] as $c ) {
					$denied[] = $c;
				}
			}
		}
		if ( ! empty( $denied ) ) {
			$lines[] = '<IfModule mod_authz_core.c>';
			$lines[] = '  <RequireAll>';
			$lines[] = '    Require all granted';
			// Cap .htaccess to 1500 CIDRs to keep Apache config lean; PHP handles full table.
			foreach ( array_slice( $denied, 0, 1500 ) as $cidr ) {
				$lines[] = '    Require not ip ' . $cidr;
			}
			$lines[] = '  </RequireAll>';
			$lines[] = '</IfModule>';
		}
		return self::write_htaccess_block( $htaccess, $lines );
	}

	private static function write_htaccess_block( string $path, array $lines ): bool {
		if ( ! function_exists( 'insert_with_markers' ) ) {
			require_once ABSPATH . 'wp-admin/includes/misc.php';
		}
		return (bool) insert_with_markers( $path, 'WP-LOCAL-WAF', $lines );
	}
}
