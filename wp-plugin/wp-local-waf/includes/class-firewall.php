<?php
/**
 * Standalone Pure-PHP WordPress Firewall Engine.
 *
 * Works on ANY WordPress hosting (shared hosting, cPanel, Managed WP, VPS):
 * - Runs Safe-Apply expired rollback recovery first (anti-lockout safety)
 * - IP Allowlist & Banlist (CIDR IPv4/IPv6)
 * - Country IP Blocking (Blocklist / Allowlist + Admin/Login-only geo-fencing)
 * - OWASP Top 10 L7 Inspection (SQLi, XSS, LFI/Traversal, RCE, PHP Injection, Scanners)
 * - WordPress Shield & CVE Virtual Patching (xmlrpc.php, user enum, sensitive files,
 *   uploads PHP, disguised PHP uploads, wp-login.php brute-force & banned usernames, honeypots)
 * - Self-Hosted SHA-256 JS Proof-of-Work Bot Challenge
 * - Security Headers injection
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WPLW_Firewall {

	const POW_COOKIE = 'wplw_pow_clearance';

	public static function default_settings(): array {
		return array(
			'waf_mode'                => 'enforce', // enforce | monitor | off
			'behind_cdn'              => false,
			'geo_mode'                => 'blocklist', // blocklist | allowlist
			'geo_rules'               => array(), // [ 'KP' => 'block_403', 'RU' => 'challenge_pow' ]
			'admin_allowed_countries' => array(), // e.g. ['US', 'EG']
			'sync_htaccess'           => false,
			'safe_apply_default'      => true,
			'safe_apply_minutes'      => 3,
			'block_xmlrpc'            => true,
			'block_user_enum'         => true,
			'block_sensitive_files'   => true,
			'block_uploads_php'       => true,
			'enable_owasp_rules'      => true,
			'enable_virtual_patches'  => true,
			'login_bruteforce'        => true,
			'login_max_attempts'      => 5,
			'login_ban_minutes'       => 30,
			'banned_usernames'        => array( 'admin', 'root', 'test', 'administrator' ),
			'honeypot_paths'          => array( '/wp-backup.zip', '/phpmyadmin', '/.env', '/wp-config.php.bak' ),
			'pow_difficulty_bits'     => 16,
			'inject_security_headers' => true,
			'auto_ban_critical'       => true,
			'auto_ban_minutes'        => 60,
			'daemon_enabled'          => false,
			'daemon_url'              => 'http://127.0.0.1:8443',
			'daemon_username'         => 'admin',
			'daemon_token'            => '',
			'kernel_block_all_ports'  => false,
			'kernel_exempt_ssh'       => true,
		);
	}

	public static function settings(): array {
		return wp_parse_args( (array) get_option( 'wplw_settings', array() ), self::default_settings() );
	}

	public static function client_ip( array $settings ): string {
		$remote = (string) ( $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1' );
		if ( ! empty( $settings['behind_cdn'] ) ) {
			foreach ( array( 'HTTP_CF_CONNECTING_IP', 'HTTP_TRUE_CLIENT_IP', 'HTTP_X_REAL_IP', 'HTTP_X_FORWARDED_FOR' ) as $hdr ) {
				if ( ! empty( $_SERVER[ $hdr ] ) ) {
					$raw   = (string) $_SERVER[ $hdr ];
					$first = trim( explode( ',', $raw )[0] );
					if ( filter_var( $first, FILTER_VALIDATE_IP ) ) {
						return $first;
					}
				}
			}
		}
		return $remote;
	}

	/**
	 * Main early-boot request inspector hooked on `plugins_loaded` (priority 1).
	 */
	public static function inspect_request(): void {
		// Emergency wp-config.php kill switch: define('WPLW_EMERGENCY_DISABLE', true);
		if ( defined( 'WPLW_EMERGENCY_DISABLE' ) && WPLW_EMERGENCY_DISABLE ) {
			return;
		}
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return;
		}

		// ALWAYS check expired Safe-Apply rollbacks BEFORE evaluating any block rule!
		WPLW_Safe_Apply::enforce_expired_rollbacks();

		$settings = self::settings();
		if ( 'off' === $settings['waf_mode'] ) {
			return;
		}

		// Inject security headers on non-admin pages.
		if ( ! empty( $settings['inject_security_headers'] ) && ! headers_sent() ) {
			@header_remove( 'X-Powered-By' );
			header( 'X-Content-Type-Options: nosniff' );
			header( 'X-Frame-Options: SAMEORIGIN' );
			header( 'Referrer-Policy: strict-origin-when-cross-origin' );
			header( 'Permissions-Policy: geolocation=(), microphone=(), camera=()' );
		}

		$ip     = self::client_ip( $settings );
		$uri    = (string) ( $_SERVER['REQUEST_URI'] ?? '/' );
		$path   = strtolower( (string) parse_url( $uri, PHP_URL_PATH ) );
		$method = strtoupper( (string) ( $_SERVER['REQUEST_METHOD'] ?? 'GET' ) );

		// Handle PoW challenge submission.
		if ( 'POST' === $method && isset( $_POST['wplw_pow_nonce'], $_POST['wplw_pow_chal'], $_POST['wplw_pow_sig'] ) ) {
			self::handle_pow_verify( $ip, (int) $settings['pow_difficulty_bits'] );
			return;
		}

		$cc      = WPLW_GeoIP::lookup( $ip );
		$monitor = ( 'monitor' === $settings['waf_mode'] );

		// 1. Allowlist check (loopback, private IPs, explicit admin allowlist).
		if ( self::is_private_or_loopback( $ip ) || self::ip_matches_list( $ip, 'allow' ) ) {
			return;
		}

		// 2. Active IP Banlist check.
		if ( self::ip_matches_list( $ip, 'ban' ) ) {
			self::enforce_verdict( $monitor, $ip, $cc, $method, $uri, 'IP-BAN', 'Client IP is on the active banlist', 'block_403', false, $settings );
			return;
		}

		// 3. Country Geo-Blocking (Whole-site + Admin/Login path-scoped Geo-Fencing).
		$geo_verdict = self::evaluate_geo( $settings, $path, $cc );
		if ( null !== $geo_verdict ) {
			if ( 'challenge_pow' === $geo_verdict['action'] ) {
				if ( ! self::has_valid_pow( $ip ) ) {
					if ( ! $monitor ) {
						WPLW_Database::log_event( array(
							'client_ip'    => $ip,
							'country_code' => $cc,
							'method'       => $method,
							'uri'          => $uri,
							'user_agent'   => (string) ( $_SERVER['HTTP_USER_AGENT'] ?? '' ),
							'rule_id'      => $geo_verdict['rule_id'],
							'rule_msg'     => $geo_verdict['msg'],
							'action'       => 'challenge_pow',
						) );
						self::serve_pow_challenge( $ip, $uri, (int) $settings['pow_difficulty_bits'] );
						exit;
					}
				}
			} elseif ( 'monitor' === $geo_verdict['action'] ) {
				WPLW_Database::log_event( array(
					'client_ip'    => $ip,
					'country_code' => $cc,
					'method'       => $method,
					'uri'          => $uri,
					'user_agent'   => (string) ( $_SERVER['HTTP_USER_AGENT'] ?? '' ),
					'rule_id'      => $geo_verdict['rule_id'],
					'rule_msg'     => '[MONITOR] ' . $geo_verdict['msg'],
					'action'       => 'monitor',
				) );
			} elseif ( 'drop_silent' === $geo_verdict['action'] || 'xdp_drop' === $geo_verdict['action'] ) {
				self::enforce_silent_drop( $monitor, $ip, $cc, $method, $uri, $geo_verdict['rule_id'], $geo_verdict['msg'] );
				return;
			} else {
				self::enforce_verdict( $monitor, $ip, $cc, $method, $uri, $geo_verdict['rule_id'], $geo_verdict['msg'], 'block_403', false, $settings );
				return;
			}
		}

		// 4. Honeypot Decoy Traps -> instant critical auto-ban!
		foreach ( (array) $settings['honeypot_paths'] as $hp ) {
			$hp = strtolower( trim( (string) $hp ) );
			if ( '' !== $hp && ( $path === $hp || 0 === strpos( $path, $hp . '/' ) ) ) {
				self::enforce_verdict( $monitor, $ip, $cc, $method, $uri, 'WP-HONEYPOT', "Honeypot trap accessed: {$hp}", 'block_403', true, $settings );
				return;
			}
		}

		// 5. WordPress Hardening Rules.
		if ( ! empty( $settings['block_xmlrpc'] ) && self::ends_with( $path, '/xmlrpc.php' ) ) {
			self::enforce_verdict( $monitor, $ip, $cc, $method, $uri, 'WP-XMLRPC', 'WordPress xmlrpc.php blocked', 'block_403', false, $settings );
			return;
		}
		if ( ! empty( $settings['block_uploads_php'] ) && preg_match( '#/wp-content/uploads/.*\.(php[0-9]?|phtml|phar|inc)$#i', $path ) ) {
			self::enforce_verdict( $monitor, $ip, $cc, $method, $uri, 'WP-UPLOADS-PHP', 'PHP execution inside uploads blocked', 'block_403', true, $settings );
			return;
		}
		if ( ! empty( $settings['block_sensitive_files'] ) && preg_match( '#(^|/)(wp-config\.php(\.bak|\.old|\.swp|~)?|readme\.html|debug\.log|\.env(\.[a-z0-9]+)?|\.git(/|$)|\.htaccess)$#i', $path ) ) {
			self::enforce_verdict( $monitor, $ip, $cc, $method, $uri, 'WP-SENSITIVE-FILE', 'Sensitive file probe blocked', 'block_403', true, $settings );
			return;
		}
		if ( ! empty( $settings['block_user_enum'] ) ) {
			if ( isset( $_GET['author'] ) && ctype_digit( (string) $_GET['author'] ) && ! is_user_logged_in() ) {
				self::enforce_verdict( $monitor, $ip, $cc, $method, $uri, 'WP-USER-ENUM-AUTHOR', 'Author ID enumeration blocked', 'block_403', false, $settings );
				return;
			}
			if ( 0 === strpos( $path, '/wp-json/wp/v2/users' ) && ! is_user_logged_in() ) {
				self::enforce_verdict( $monitor, $ip, $cc, $method, $uri, 'WP-USER-ENUM-REST', 'Unauthenticated REST users listing blocked', 'block_403', false, $settings );
				return;
			}
		}

		// 6. Disguised PHP Upload Shield.
		if ( ! empty( $_FILES ) ) {
			foreach ( $_FILES as $file ) {
				$names = is_array( $file['name'] ) ? $file['name'] : array( $file['name'] );
				$tmps  = is_array( $file['tmp_name'] ) ? $file['tmp_name'] : array( $file['tmp_name'] );
				foreach ( $names as $i => $fname ) {
					if ( preg_match( '/\.(php[0-9]?|phtml|phar|shtml)(\.[^.]+)?$/i', (string) $fname ) ) {
						self::enforce_verdict( $monitor, $ip, $cc, $method, $uri, 'WP-UPLOAD-EXEC', "Executable upload blocked: {$fname}", 'block_403', true, $settings );
						return;
					}
					$tmp = (string) ( $tmps[ $i ] ?? '' );
					if ( '' !== $tmp && is_readable( $tmp ) ) {
						$head = strtolower( (string) @file_get_contents( $tmp, false, null, 0, 8192 ) );
						if ( false !== strpos( $head, '<?php' ) || false !== strpos( $head, '<?=' ) ) {
							self::enforce_verdict( $monitor, $ip, $cc, $method, $uri, 'WP-UPLOAD-POLYGLOT', "Embedded PHP payload detected in uploaded file: {$fname}", 'block_403', true, $settings );
							return;
						}
					}
				}
			}
		}

		// 7. WordPress CVE Virtual Patches.
		if ( ! empty( $settings['enable_virtual_patches'] ) ) {
			$vp = self::check_virtual_patches( $path, (string) ( $_SERVER['QUERY_STRING'] ?? '' ) );
			if ( null !== $vp ) {
				self::enforce_verdict( $monitor, $ip, $cc, $method, $uri, $vp[0], $vp[1], 'block_403', true, $settings );
				return;
			}
		}

		// 8. OWASP Top 10 L7 Inspection (Skip logged-in admins editing posts in wp-admin/REST to prevent Gutenberg false positives).
		if ( ! empty( $settings['enable_owasp_rules'] ) && ! ( is_user_logged_in() && current_user_can( 'edit_posts' ) && ( is_admin() || 0 === strpos( $path, '/wp-json/wp/v2/' ) ) ) ) {
			$owasp = self::check_owasp_payloads( $uri );
			if ( null !== $owasp ) {
				self::enforce_verdict( $monitor, $ip, $cc, $method, $uri, $owasp[0], $owasp[1], 'block_403', true, $settings );
				return;
			}
		}
	}

	/**
	 * Hooked to `authenticate` & `wp_login_failed` for dual-key wp-login.php brute-force defense.
	 */
	public static function on_authenticate( $user, string $username ) {
		if ( '' === $username ) {
			return $user;
		}
		$settings = self::settings();
		if ( empty( $settings['login_bruteforce'] ) || 'off' === $settings['waf_mode'] ) {
			return $user;
		}
		$ip = self::client_ip( $settings );
		if ( self::is_private_or_loopback( $ip ) || self::ip_matches_list( $ip, 'allow' ) ) {
			return $user;
		}

		$lower = strtolower( trim( $username ) );
		foreach ( (array) $settings['banned_usernames'] as $banned ) {
			if ( $lower === strtolower( trim( (string) $banned ) ) ) {
				self::auto_ban_ip( $ip, (int) $settings['login_ban_minutes'], "Banned login username attempted: {$lower}", $settings );
				WPLW_Database::log_event( array(
					'client_ip'    => $ip,
					'country_code' => WPLW_GeoIP::lookup( $ip ),
					'method'       => 'POST',
					'uri'          => '/wp-login.php',
					'rule_id'      => 'WP-LOGIN-BANNED-USER',
					'rule_msg'     => "Banned username attempted: {$lower}",
					'action'       => 'block_403',
				) );
				return new WP_Error( 'wplw_locked', 'Access denied by WP-Local-WAF.' );
			}
		}
		return $user;
	}

	public static function on_login_failed( string $username ): void {
		$settings = self::settings();
		if ( empty( $settings['login_bruteforce'] ) || 'off' === $settings['waf_mode'] ) {
			return;
		}
		$ip = self::client_ip( $settings );
		if ( self::is_private_or_loopback( $ip ) || self::ip_matches_list( $ip, 'allow' ) ) {
			return;
		}
		$key  = 'wplw_lf_' . md5( $ip );
		$hits = (int) get_transient( $key ) + 1;
		set_transient( $key, $hits, 5 * MINUTE_IN_SECONDS );

		$max = max( 3, (int) $settings['login_max_attempts'] );
		if ( $hits >= $max ) {
			delete_transient( $key );
			self::auto_ban_ip( $ip, (int) $settings['login_ban_minutes'], "Exceeded {$max} failed wp-login.php attempts (user: {$username})", $settings );
			WPLW_Database::log_event( array(
				'client_ip'    => $ip,
				'country_code' => WPLW_GeoIP::lookup( $ip ),
				'method'       => 'POST',
				'uri'          => '/wp-login.php',
				'rule_id'      => 'WP-LOGIN-BRUTEFORCE',
				'rule_msg'     => "Auto-banned after {$max} failed login attempts",
				'action'       => 'block_403',
			) );
		}
	}

	private static function evaluate_geo( array $settings, string $path, string $cc ): ?array {
		if ( '' === $cc ) {
			return null;
		}

		// Admin/Login-only Geo-Fencing.
		$admin_ccs = array_filter( array_map( 'strtoupper', (array) ( $settings['admin_allowed_countries'] ?? array() ) ) );
		if ( ! empty( $admin_ccs ) && ( self::ends_with( $path, '/wp-login.php' ) || 0 === strpos( $path, '/wp-admin' ) || self::ends_with( $path, '/xmlrpc.php' ) ) ) {
			if ( ! in_array( $cc, $admin_ccs, true ) ) {
				return array(
					'action'  => 'block_403',
					'rule_id' => 'GEO-ADMIN-FENCE',
					'msg'     => "Admin/Login access denied from country {$cc}",
				);
			}
		}

		$rules = (array) ( $settings['geo_rules'] ?? array() );
		$act   = (string) ( $rules[ $cc ] ?? 'default' );
		$mode  = (string) ( $settings['geo_mode'] ?? 'blocklist' );

		if ( 'allowlist' === $mode ) {
			if ( 'allow' === $act ) {
				return null;
			}
			return array(
				'action'  => 'block_403',
				'rule_id' => "GEO-ALLOWLIST-{$cc}",
				'msg'     => "Country {$cc} is not in Geo Allowlist",
			);
		}

		if ( '' !== $act && 'default' !== $act && 'allow' !== $act ) {
			return array(
				'action'  => $act,
				'rule_id' => "GEO-BLOCK-{$cc}",
				'msg'     => "Country {$cc} blocked by Geo policy ({$act})",
			);
		}
		return null;
	}

	private static function check_virtual_patches( string $path, string $query ): ?array {
		if ( false !== strpos( $path, '/wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php' ) ) {
			return array( 'VP-WP-FILEMANAGER', 'Virtual Patch [CVE-2020-25213]: WP File Manager elFinder RCE blocked' );
		}
		if ( false !== strpos( $path, '/wp-json/reallysimplessl/v1/two_fa/skip_onboarding' ) ) {
			return array( 'VP-RSSSL-AUTHBYPASS', 'Virtual Patch [CVE-2024-10924]: Really Simple Security auth bypass blocked' );
		}
		if ( false !== strpos( $path, '/wp-json/bricks/v1/render_element' ) && ! is_user_logged_in() ) {
			return array( 'VP-BRICKS-RCE', 'Virtual Patch [CVE-2024-25600]: Bricks Builder unauthenticated render_element blocked' );
		}
		if ( false !== stripos( $query, 'action=revslider_show_image' ) && false !== stripos( $query, 'wp-config' ) ) {
			return array( 'VP-REVSLIDER-LFI', 'Virtual Patch [CVE-2014-9734]: Slider Revolution arbitrary file download blocked' );
		}
		return null;
	}

	private static function check_owasp_payloads( string $uri ): ?array {
		$ua     = (string) ( $_SERVER['HTTP_USER_AGENT'] ?? '' );
		$target = urldecode( $uri ) . ' ' . implode( ' ', array_map( 'strval', array_filter( $_GET, 'is_scalar' ) ) );
		if ( ! empty( $_POST ) ) {
			foreach ( $_POST as $v ) {
				if ( is_scalar( $v ) ) {
					$target .= ' ' . substr( (string) $v, 0, 4096 );
				}
			}
		}

		if ( preg_match( '/(sqlmap|nikto|wpscan|acunetix|nuclei|zgrab|masscan|dirbuster|gobuster|ffuf|havij)/i', $ua ) ) {
			return array( 'OWASP-913100', 'Malicious vulnerability scanner User-Agent blocked' );
		}
		if ( preg_match( '/(\bunion\b.{0,30}\bselect\b|\bsleep\s*\(\s*\d+\s*\)|\bbenchmark\s*\(|\binformation_schema\.tables\b|\'\s*or\s*[\'"]?1[\'"]?\s*=\s*[\'"]?1)/i', $target ) ) {
			return array( 'OWASP-942100', 'SQL Injection pattern detected' );
		}
		if ( preg_match( '/(<\s*script\b|javascript\s*:|on(error|load|mouseover|click)\s*=|<\s*iframe\b)/i', $target ) ) {
			return array( 'OWASP-941100', 'Cross-Site Scripting (XSS) payload detected' );
		}
		if ( preg_match( '#(\.\./|\.\.\\\\|/etc/passwd|/etc/shadow|/proc/self/environ|php://filter|php://input|expect://)#i', $target ) ) {
			return array( 'OWASP-930100', 'Path Traversal / Local File Inclusion (LFI) detected' );
		}
		if ( preg_match( '/(<\?php|\beval\s*\(\s*(\$|base64_decode|gzinflate)|\bshell_exec\s*\(|\bpassthru\s*\(|;\s*(wget|curl|bash|sh|nc)\s+)/i', $target ) ) {
			return array( 'OWASP-932100', 'Remote Code / PHP Injection attempt detected' );
		}
		return null;
	}

	private static function enforce_silent_drop(
		bool $monitor,
		string $ip,
		string $cc,
		string $method,
		string $uri,
		string $rule_id,
		string $msg
	): void {
		WPLW_Database::log_event( array(
			'layer'        => 'php',
			'client_ip'    => $ip,
			'country_code' => $cc,
			'method'       => $method,
			'uri'          => $uri,
			'user_agent'   => (string) ( $_SERVER['HTTP_USER_AGENT'] ?? '' ),
			'rule_id'      => $rule_id,
			'rule_msg'     => $monitor ? '[MONITOR] ' . $msg : $msg,
			'action'       => $monitor ? 'monitor' : 'drop_silent',
		) );

		if ( $monitor ) {
			return;
		}

		// Discard any buffered output and terminate connection silently without a 403 HTML reply.
		while ( ob_get_level() > 0 ) {
			@ob_end_clean();
		}
		if ( ! headers_sent() ) {
			header( 'Connection: close' );
			header( 'Content-Length: 0' );
			http_response_code( 444 );
		}
		if ( function_exists( 'fastcgi_finish_request' ) ) {
			@fastcgi_finish_request();
		}
		exit;
	}

	private static function enforce_verdict(
		bool $monitor,
		string $ip,
		string $cc,
		string $method,
		string $uri,
		string $rule_id,
		string $msg,
		string $action,
		bool $critical,
		array $settings
	): void {
		WPLW_Database::log_event( array(
			'layer'        => 'php',
			'client_ip'    => $ip,
			'country_code' => $cc,
			'method'       => $method,
			'uri'          => $uri,
			'user_agent'   => (string) ( $_SERVER['HTTP_USER_AGENT'] ?? '' ),
			'rule_id'      => $rule_id,
			'rule_msg'     => $monitor ? '[MONITOR] ' . $msg : $msg,
			'action'       => $monitor ? 'monitor' : $action,
		) );

		if ( $monitor ) {
			return;
		}

		if ( $critical && ! empty( $settings['auto_ban_critical'] ) ) {
			self::auto_ban_ip( $ip, (int) $settings['auto_ban_minutes'], $msg, $settings );
		}

		status_header( 403 );
		header( 'Content-Type: text/html; charset=utf-8' );
		header( 'X-WAF-Block: ' . $rule_id );
		echo '<!DOCTYPE html><html><head><meta charset="utf-8"><title>Access Denied — WP-Local-WAF</title>'
			. '<style>body{font-family:system-ui,sans-serif;background:#0b1120;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}'
			. '.box{background:#111827;border:1px solid #334155;border-radius:12px;padding:2rem;max-width:480px;text-align:center}'
			. 'h1{color:#f87171;margin-top:0}code{background:#1e293b;padding:2px 6px;border-radius:4px;color:#38bdf8}</style></head>'
			. '<body><div class="box"><h1>Access Blocked</h1><p>This request was blocked by <strong>WP-Local-WAF</strong>.</p>'
			. '<p>Rule: <code>' . esc_html( $rule_id ) . '</code></p>'
			. '<p style="color:#94a3b8;font-size:.85rem">IP: ' . esc_html( $ip . ' ' . $cc ) . '</p></div></body></html>';
		exit;
	}

	private static function auto_ban_ip( string $ip, int $minutes, string $reason, array $settings ): void {
		$minutes = max( 5, $minutes );
		$expires = gmdate( 'Y-m-d H:i:s', time() + ( $minutes * 60 ) );
		WPLW_Database::upsert_ip( $ip, 'ban', 'autoban', $reason, $expires );
		if ( ! empty( $settings['daemon_enabled'] ) && class_exists( 'WPLW_Daemon_Bridge' ) ) {
			WPLW_Daemon_Bridge::push_ip_ban( $ip, $minutes, $reason );
		}
	}

	private static function ip_matches_list( string $ip, string $list_type ): bool {
		foreach ( WPLW_Database::list_ips( $list_type ) as $row ) {
			if ( WPLW_GeoIP::ip_in_cidr( $ip, (string) $row['cidr'] ) ) {
				return true;
			}
		}
		return false;
	}

	private static function ends_with( string $haystack, string $needle ): bool {
		$len = strlen( $needle );
		if ( 0 === $len ) {
			return true;
		}
		return substr( $haystack, -$len ) === $needle;
	}

	private static function is_private_or_loopback( string $ip ): bool {
		if ( '127.0.0.1' === $ip || '::1' === $ip ) {
			return true;
		}
		return false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
	}

	// --- Self-Hosted SHA-256 JS Proof-of-Work Challenge ---

	private static function pow_secret(): string {
		return hash( 'sha256', ( defined( 'AUTH_SALT' ) ? AUTH_SALT : 'wplw' ) . '|wplw_pow_v1' );
	}

	private static function has_valid_pow( string $ip ): bool {
		if ( empty( $_COOKIE[ self::POW_COOKIE ] ) ) {
			return false;
		}
		$parts = explode( '.', (string) $_COOKIE[ self::POW_COOKIE ] );
		if ( 2 !== count( $parts ) ) {
			return false;
		}
		$exp = (int) $parts[0];
		if ( time() > $exp ) {
			return false;
		}
		$expected = hash_hmac( 'sha256', "{$ip}|{$exp}", self::pow_secret() );
		return hash_equals( $expected, $parts[1] );
	}

	private static function handle_pow_verify( string $ip, int $bits ): void {
		$bits     = max( 8, min( 22, $bits ) );
		$chal     = sanitize_text_field( (string) $_POST['wplw_pow_chal'] );
		$nonce    = sanitize_text_field( (string) $_POST['wplw_pow_nonce'] );
		$sig      = sanitize_text_field( (string) $_POST['wplw_pow_sig'] );
		$redirect = (string) ( $_POST['wplw_pow_redirect'] ?? '/' );
		if ( '' === $redirect || '/' !== $redirect[0] || 0 === strpos( $redirect, '//' ) ) {
			$redirect = '/';
		}

		$expected_sig = hash_hmac( 'sha256', "chal|{$ip}|{$chal}", self::pow_secret() );
		if ( ! hash_equals( $expected_sig, $sig ) ) {
			wp_die( 'Invalid PoW signature.', 'WP-Local-WAF', array( 'response' => 403 ) );
		}
		$hash       = hash( 'sha256', "{$chal}:{$nonce}", true );
		$full_bytes = intdiv( $bits, 8 );
		$rem_bits   = $bits % 8;
		for ( $i = 0; $i < $full_bytes; $i++ ) {
			if ( 0 !== ord( $hash[ $i ] ) ) {
				wp_die( 'Invalid PoW solution.', 'WP-Local-WAF', array( 'response' => 403 ) );
			}
		}
		if ( $rem_bits > 0 ) {
			$mask = ( 0xFF << ( 8 - $rem_bits ) ) & 0xFF;
			if ( 0 !== ( ord( $hash[ $full_bytes ] ) & $mask ) ) {
				wp_die( 'Invalid PoW solution.', 'WP-Local-WAF', array( 'response' => 403 ) );
			}
		}

		$exp   = time() + 1800;
		$token = $exp . '.' . hash_hmac( 'sha256', "{$ip}|{$exp}", self::pow_secret() );
		setcookie( self::POW_COOKIE, $token, array(
			'expires'  => $exp,
			'path'     => '/',
			'httponly' => true,
			'samesite' => 'Lax',
		) );
		wp_safe_redirect( home_url( $redirect ) );
		exit;
	}

	private static function serve_pow_challenge( string $ip, string $uri, int $bits ): void {
		$bits = max( 8, min( 22, $bits ) );
		$chal = bin2hex( random_bytes( 16 ) );
		$sig  = hash_hmac( 'sha256', "chal|{$ip}|{$chal}", self::pow_secret() );

		status_header( 429 );
		header( 'Content-Type: text/html; charset=utf-8' );
		header( 'Cache-Control: no-store' );
		?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Checking your browser — WP-Local-WAF</title>
<style>body{margin:0;font-family:system-ui,sans-serif;background:#0b1120;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh}
.card{background:#111827;border:1px solid #1f2937;border-radius:14px;padding:2rem;max-width:440px;width:90%;text-align:center}
.sp{width:36px;height:36px;border:3px solid #1e293b;border-top-color:#38bdf8;border-radius:50%;margin:0 auto 1rem;animation:s .8s linear infinite}
@keyframes s{to{transform:rotate(360deg)}}</style></head>
<body><div class="card"><div class="sp"></div><h2>Verifying your browser</h2>
<p style="color:#94a3b8;font-size:.9rem">WP-Local-WAF is performing a quick automatic security verification.</p>
<p id="st" style="color:#64748b;font-size:.8rem">Solving SHA-256 verification (<?php echo (int) $bits; ?> bits)...</p>
<form id="f" method="POST" action="<?php echo esc_url( home_url( '/' ) ); ?>">
<input type="hidden" name="wplw_pow_chal" value="<?php echo esc_attr( $chal ); ?>">
<input type="hidden" name="wplw_pow_sig" value="<?php echo esc_attr( $sig ); ?>">
<input type="hidden" name="wplw_pow_redirect" value="<?php echo esc_attr( $uri ); ?>">
<input type="hidden" name="wplw_pow_nonce" id="n" value="">
</form></div>
<script>(async()=>{const c=<?php echo wp_json_encode( $chal ); ?>,b=<?php echo (int) $bits; ?>,e=new TextEncoder(),fb=Math.floor(b/8),rb=b%8,m=rb?(0xff<<(8-rb))&0xff:0;
const ok=u=>{for(let i=0;i<fb;i++)if(u[i]!==0)return false;return rb?(u[fb]&m)===0:true;};
for(let i=0;i<5000000;i++){const d=new Uint8Array(await crypto.subtle.digest('SHA-256',e.encode(c+':'+i)));
if(ok(d)){document.getElementById('st').textContent='Verified! Redirecting...';document.getElementById('n').value=String(i);document.getElementById('f').submit();return;}}})();</script>
</body></html>
		<?php
	}
}
