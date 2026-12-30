<?php
/**
 * WordPress Admin Dashboard UI for WP-Local-WAF.
 * Supports both Standalone Pure-PHP mode and Hybrid Kernel eBPF/XDP Daemon mode.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WPLW_Admin {

	public static function init(): void {
		add_action( 'admin_menu', array( __CLASS__, 'register_menu' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'enqueue_assets' ) );
		add_action( 'admin_init', array( __CLASS__, 'handle_post_actions' ) );
	}

	public static function register_menu(): void {
		add_menu_page(
			'WP-Local-WAF',
			'WP-Local-WAF',
			'manage_options',
			'wp-local-waf',
			array( __CLASS__, 'render_page' ),
			'dashicons-shield',
			80
		);
	}

	public static function enqueue_assets( string $hook ): void {
		if ( 'toplevel_page_wp-local-waf' !== $hook ) {
			return;
		}
		wp_enqueue_style( 'wplw-admin', WPLW_PLUGIN_URL . 'assets/admin.css', array(), WPLW_VERSION );
	}

	public static function handle_post_actions(): void {
		if ( ! is_admin() || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		if ( empty( $_POST['wplw_action'] ) ) {
			return;
		}
		check_admin_referer( 'wplw_admin_nonce', 'wplw_nonce' );

		$action   = sanitize_key( (string) $_POST['wplw_action'] );
		$settings = WPLW_Firewall::settings();
		$admin_ip = WPLW_Firewall::client_ip( $settings );
		$notice   = '';
		$type     = 'success';

		switch ( $action ) {
			case 'confirm_change':
				$id = sanitize_text_field( (string) ( $_POST['change_id'] ?? '' ) );
				if ( WPLW_Safe_Apply::confirm( $id ) ) {
					$notice = 'Changes confirmed! Auto-rollback safety timer cancelled.';
				}
				break;

			case 'rollback_change':
				$id = sanitize_text_field( (string) ( $_POST['change_id'] ?? '' ) );
				if ( WPLW_Safe_Apply::rollback( $id ) ) {
					$notice = 'Rolled back cleanly to the previous known-good configuration.';
					$type   = 'warning';
				}
				break;

			case 'save_geo':
				$new_mode   = ( 'allowlist' === ( $_POST['geo_mode'] ?? '' ) ) ? 'allowlist' : 'blocklist';
				$raw_rules  = (array) ( $_POST['geo_rules'] ?? array() );
				$clean      = array();
				$allowed_ac = array( 'xdp_drop', 'drop_silent', 'block_403', 'challenge_pow', 'monitor', 'allow' );
				foreach ( $raw_rules as $cc => $act ) {
					$cc  = strtoupper( sanitize_text_field( (string) $cc ) );
					$act = sanitize_key( (string) $act );
					if ( 2 === strlen( $cc ) && in_array( $act, $allowed_ac, true ) ) {
						$clean[ $cc ] = $act;
					}
				}
				$admin_ccs_raw = sanitize_text_field( (string) ( $_POST['admin_allowed_countries'] ?? '' ) );
				$admin_ccs     = array_values( array_filter( array_map( static function ( $v ) {
					$v = strtoupper( trim( $v ) );
					return 2 === strlen( $v ) ? $v : '';
				}, explode( ',', $admin_ccs_raw ) ) ) );

				$safe_enabled = ! empty( $_POST['safe_apply_enabled'] );
				$safe_minutes = max( 1, min( 60, (int) ( $_POST['safe_apply_minutes'] ?? 3 ) ) );
				$sync_ht      = ! empty( $_POST['sync_htaccess'] );

				// Snapshot BEFORE saving if Safe-Apply Auto-Rollback is checked!
				if ( $safe_enabled ) {
					WPLW_Safe_Apply::begin(
						'geo_policy',
						sprintf( 'Geo policy update (%s mode, %d active country rules)', $new_mode, count( $clean ) ),
						$safe_minutes,
						$admin_ip
					);
				}

				$settings['geo_mode']                = $new_mode;
				$settings['geo_rules']               = $clean;
				$settings['admin_allowed_countries'] = $admin_ccs;
				$settings['sync_htaccess']           = $sync_ht;
				$settings['safe_apply_default']      = $safe_enabled;
				$settings['safe_apply_minutes']      = $safe_minutes;
				update_option( 'wplw_settings', $settings, false );

				// Auto-sync IP ranges for newly selected countries & push to daemon if connected.
				$sync_res = WPLW_GeoIP::sync_countries();
				if ( ! empty( $settings['daemon_enabled'] ) ) {
					WPLW_Daemon_Bridge::push_geo_policy( $settings, $safe_enabled, $safe_minutes );
				}

				$notice = $safe_enabled
					? "Country policy applied with {$safe_minutes}-minute auto-rollback safety timer! Click Confirm above to keep changes. " . ( $sync_res['message'] ?? '' )
					: 'Country policy saved. ' . ( $sync_res['message'] ?? '' );
				break;

			case 'sync_geo_now':
				$res    = WPLW_GeoIP::sync_countries();
				$notice = (string) ( $res['message'] ?? 'Sync finished.' );
				$type   = ! empty( $res['ok'] ) ? 'success' : 'error';
				if ( ! empty( $settings['daemon_enabled'] ) ) {
					WPLW_Daemon_Bridge::trigger_daemon_geo_sync();
				}
				break;

			case 'save_shield':
				$settings['waf_mode']                = in_array( $_POST['waf_mode'] ?? '', array( 'enforce', 'monitor', 'off' ), true ) ? (string) $_POST['waf_mode'] : 'enforce';
				$settings['behind_cdn']              = ! empty( $_POST['behind_cdn'] );
				$settings['block_xmlrpc']            = ! empty( $_POST['block_xmlrpc'] );
				$settings['block_user_enum']         = ! empty( $_POST['block_user_enum'] );
				$settings['block_sensitive_files']   = ! empty( $_POST['block_sensitive_files'] );
				$settings['block_uploads_php']       = ! empty( $_POST['block_uploads_php'] );
				$settings['enable_owasp_rules']      = ! empty( $_POST['enable_owasp_rules'] );
				$settings['enable_virtual_patches']  = ! empty( $_POST['enable_virtual_patches'] );
				$settings['login_bruteforce']        = ! empty( $_POST['login_bruteforce'] );
				$settings['login_max_attempts']      = max( 3, (int) ( $_POST['login_max_attempts'] ?? 5 ) );
				$settings['login_ban_minutes']       = max( 5, (int) ( $_POST['login_ban_minutes'] ?? 30 ) );
				$settings['inject_security_headers'] = ! empty( $_POST['inject_security_headers'] );
				$settings['auto_ban_critical']       = ! empty( $_POST['auto_ban_critical'] );
				$settings['auto_ban_minutes']        = max( 5, (int) ( $_POST['auto_ban_minutes'] ?? 60 ) );
				$settings['pow_difficulty_bits']     = max( 8, min( 22, (int) ( $_POST['pow_difficulty_bits'] ?? 16 ) ) );

				$banned_raw                   = sanitize_text_field( (string) ( $_POST['banned_usernames'] ?? '' ) );
				$settings['banned_usernames'] = array_values( array_filter( array_map( 'trim', explode( ',', $banned_raw ) ) ) );

				update_option( 'wplw_settings', $settings, false );
				$notice = 'WordPress Shield & OWASP settings saved.';
				break;

			case 'add_ip':
				$cidr      = sanitize_text_field( (string) ( $_POST['cidr'] ?? '' ) );
				$list_type = ( 'allow' === ( $_POST['list_type'] ?? '' ) ) ? 'allow' : 'ban';
				$reason    = sanitize_text_field( (string) ( $_POST['reason'] ?? 'Manual admin entry' ) );
				$ttl_min   = (int) ( $_POST['ttl_minutes'] ?? 60 );
				$expires   = ( 'ban' === $list_type && $ttl_min > 0 ) ? gmdate( 'Y-m-d H:i:s', time() + ( $ttl_min * 60 ) ) : null;
				if ( '' !== $cidr ) {
					WPLW_Database::upsert_ip( $cidr, $list_type, 'manual', $reason, $expires );
					if ( 'ban' === $list_type && ! empty( $settings['daemon_enabled'] ) ) {
						WPLW_Daemon_Bridge::push_ip_ban( $cidr, $ttl_min, $reason );
					}
					$notice = sprintf( 'Added %s to %s list.', $cidr, $list_type );
				}
				break;

			case 'delete_ip':
				WPLW_Database::delete_ip( (int) ( $_POST['ip_id'] ?? 0 ) );
				$notice = 'IP entry removed.';
				break;

			case 'run_fim_scan':
				$report = WPLW_FIM::run_scan();
				$notice = sprintf(
					'FIM & Malware Scan complete: checked %d core files & %d uploads — %d finding(s).',
					(int) $report['core_checked'],
					(int) $report['uploads_scanned'],
					count( (array) $report['findings'] )
				);
				$type   = empty( $report['findings'] ) ? 'success' : 'warning';
				break;

			case 'connect_daemon':
				$enabled = ! empty( $_POST['daemon_enabled'] );
				$url     = esc_url_raw( trim( (string) ( $_POST['daemon_url'] ?? 'http://127.0.0.1:8443' ) ) );
				$user    = sanitize_text_field( (string) ( $_POST['daemon_username'] ?? 'admin' ) );
				$pass    = (string) ( $_POST['daemon_password'] ?? '' );
				$totp    = sanitize_text_field( (string) ( $_POST['daemon_totp'] ?? '' ) );

				$settings['daemon_enabled']  = $enabled;
				$settings['daemon_url']      = $url;
				$settings['daemon_username'] = $user;

				if ( $enabled && '' !== $pass ) {
					$login = WPLW_Daemon_Bridge::login_and_get_token( $url, $user, $pass, $totp );
					if ( ! empty( $login['ok'] ) ) {
						$settings['daemon_token'] = $login['token'];
						update_option( 'wplw_settings', $settings, false );
						WPLW_Daemon_Bridge::push_geo_policy( $settings, false, 0 );
						WPLW_Daemon_Bridge::push_kernel_scope(
							! empty( $settings['kernel_block_all_ports'] ),
							! isset( $settings['kernel_exempt_ssh'] ) || ! empty( $settings['kernel_exempt_ssh'] ),
							false,
							0
						);
						$notice = 'Connected to local Go + Kernel eBPF/XDP daemon! Country & IP rules now sync into kernel maps.';
					} else {
						$type   = 'error';
						$notice = 'Daemon connection failed: ' . (string) ( $login['error'] ?? 'unknown error' );
					}
				} else {
					update_option( 'wplw_settings', $settings, false );
					$notice = $enabled ? 'Daemon settings updated.' : 'Switched to Standalone Pure-PHP mode (daemon sync disabled).';
				}
				break;

			case 'save_kernel_scope':
				$block_all    = ! empty( $_POST['kernel_block_all_ports'] );
				$exempt_ssh   = ! empty( $_POST['kernel_exempt_ssh'] );
				$safe_enabled = ! empty( $_POST['safe_apply_enabled'] );
				$safe_minutes = max( 1, min( 60, (int) ( $_POST['safe_apply_minutes'] ?? 3 ) ) );

				if ( $safe_enabled ) {
					$desc = $block_all
						? ( $exempt_ssh ? 'Kernel eBPF scope: ALL incoming traffic (SSH port 22 exempt)' : 'Kernel eBPF scope: ALL incoming traffic (INCLUDING SSH port 22!)' )
						: 'Kernel eBPF scope: Web ports (80/443) only';
					WPLW_Safe_Apply::begin( 'kernel_config', $desc, $safe_minutes, $admin_ip );
				}

				$settings['kernel_block_all_ports'] = $block_all;
				$settings['kernel_exempt_ssh']      = $exempt_ssh;
				update_option( 'wplw_settings', $settings, false );

				$res = WPLW_Daemon_Bridge::push_kernel_scope( $block_all, $exempt_ssh, $safe_enabled, $safe_minutes );
				if ( ! empty( $res['ok'] ) ) {
					$scope_label = $block_all
						? ( $exempt_ssh ? 'ALL incoming ports & protocols (SSH port 22 kept safe)' : 'ALL incoming ports & protocols (INCLUDING SSH port 22!)' )
						: 'Web ports (80/443) only';
					$notice = "Kernel eBPF traffic scope updated live to: {$scope_label}." . ( $safe_enabled ? " Auto-rollback armed for {$safe_minutes} min." : '' );
				} else {
					$type   = 'warning';
					$notice = 'Saved locally, but could not push to kernel daemon: ' . (string) ( $res['error'] ?? 'not connected' );
				}
				break;
		}

		if ( '' !== $notice ) {
			set_transient( 'wplw_admin_notice_' . get_current_user_id(), array( 'msg' => $notice, 'type' => $type ), 30 );
		}
		$tab = sanitize_key( (string) ( $_POST['wplw_tab'] ?? 'overview' ) );
		wp_safe_redirect( admin_url( 'admin.php?page=wp-local-waf&tab=' . $tab ) );
		exit;
	}

	public static function render_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$tab      = sanitize_key( (string) ( $_GET['tab'] ?? 'overview' ) );
		$settings = WPLW_Firewall::settings();
		$stats    = WPLW_Database::get_stats();
		$geo_meta = (array) get_option( 'wplw_geo_meta', array() );
		$pending  = WPLW_Safe_Apply::list_pending();
		$admin_ip = WPLW_Firewall::client_ip( $settings );
		$admin_cc = WPLW_GeoIP::lookup( $admin_ip );
		$daemon   = WPLW_Daemon_Bridge::fetch_status();

		$flash = get_transient( 'wplw_admin_notice_' . get_current_user_id() );
		if ( $flash ) {
			delete_transient( 'wplw_admin_notice_' . get_current_user_id() );
		}

		$tabs = array(
			'overview' => 'Overview',
			'geo'      => 'Country Blocking',
			'logs'     => 'Traffic Logs',
			'shield'   => 'WP Shield & OWASP',
			'ips_fim'  => 'IP Lists & FIM Scanner',
			'kernel'   => 'Kernel eBPF / XDP',
		);
		?>
		<div class="wrap wplw-wrap">
			<div class="wplw-header">
				<div>
					<h1>🛡️ WP-Local-WAF <span class="wplw-badge wplw-badge-info">v<?php echo esc_html( WPLW_VERSION ); ?></span></h1>
					<p>
						Mode:
						<?php if ( $daemon ) : ?>
							<span class="wplw-badge wplw-badge-ok">Hybrid Kernel Turbo (<?php echo esc_html( (string) ( $daemon['firewall']['backend'] ?? 'connected' ) ); ?>)</span>
						<?php else : ?>
							<span class="wplw-badge wplw-badge-info">Standalone Pure-PHP WAF</span>
						<?php endif; ?>
						&nbsp;·&nbsp; WAF Status: <strong><?php echo esc_html( strtoupper( $settings['waf_mode'] ) ); ?></strong>
						&nbsp;·&nbsp; Your IP: <code><?php echo esc_html( $admin_ip ); ?></code>
						<?php if ( $admin_cc ) : ?>
							(<?php echo esc_html( WPLW_Countries::flag( $admin_cc ) . ' ' . $admin_cc ); ?>)
						<?php endif; ?>
					</p>
				</div>
				<div>
					<span class="wplw-badge wplw-badge-ok">100% Free &amp; Local</span>
				</div>
			</div>

			<?php if ( $flash ) : ?>
				<div class="notice notice-<?php echo esc_attr( $flash['type'] ); ?> is-dismissible"><p><?php echo esc_html( $flash['msg'] ); ?></p></div>
			<?php endif; ?>

			<?php foreach ( $pending as $pc ) : ?>
				<?php $exp_ts = strtotime( $pc['expires_at'] . ' UTC' ); ?>
				<div class="wplw-rollback-banner" data-expires="<?php echo (int) $exp_ts; ?>">
					<div>
						<strong>⚠️ Safe-Apply Auto-Rollback Active (<span class="wplw-countdown">--:--</span> remaining)</strong>
						<div><?php echo esc_html( $pc['description'] ); ?> — If you locked yourself out, wait for the timer to expire and previous rules will automatically restore!</div>
					</div>
					<div class="wplw-row">
						<form method="post" style="display:inline">
							<?php wp_nonce_field( 'wplw_admin_nonce', 'wplw_nonce' ); ?>
							<input type="hidden" name="wplw_action" value="confirm_change">
							<input type="hidden" name="wplw_tab" value="<?php echo esc_attr( $tab ); ?>">
							<input type="hidden" name="change_id" value="<?php echo esc_attr( $pc['id'] ); ?>">
							<button class="button button-primary" type="submit">✓ Confirm &amp; Keep Changes</button>
						</form>
						<form method="post" style="display:inline">
							<?php wp_nonce_field( 'wplw_admin_nonce', 'wplw_nonce' ); ?>
							<input type="hidden" name="wplw_action" value="rollback_change">
							<input type="hidden" name="wplw_tab" value="<?php echo esc_attr( $tab ); ?>">
							<input type="hidden" name="change_id" value="<?php echo esc_attr( $pc['id'] ); ?>">
							<button class="button" type="submit">↺ Rollback Now</button>
						</form>
					</div>
				</div>
			<?php endforeach; ?>

			<div class="wplw-tabs">
				<?php foreach ( $tabs as $slug => $label ) : ?>
					<a href="<?php echo esc_url( admin_url( 'admin.php?page=wp-local-waf&tab=' . $slug ) ); ?>" class="<?php echo $tab === $slug ? 'active' : ''; ?>">
						<?php echo esc_html( $label ); ?>
					</a>
				<?php endforeach; ?>
			</div>

			<?php
			switch ( $tab ) {
				case 'geo':
					self::render_geo_tab( $settings, $geo_meta );
					break;
				case 'logs':
					self::render_logs_tab();
					break;
				case 'shield':
					self::render_shield_tab( $settings );
					break;
				case 'ips_fim':
					self::render_ips_fim_tab();
					break;
				case 'kernel':
					self::render_kernel_tab( $settings, $daemon );
					break;
				default:
					self::render_overview_tab( $settings, $stats, $geo_meta, $daemon );
			}
			?>
		</div>
		<script>
		(function(){
			function tick(){
				document.querySelectorAll('.wplw-rollback-banner').forEach(function(el){
					var exp = parseInt(el.getAttribute('data-expires'), 10);
					var diff = Math.max(0, exp - Math.floor(Date.now()/1000));
					var m = String(Math.floor(diff/60)).padStart(2,'0');
					var s = String(diff%60).padStart(2,'0');
					var span = el.querySelector('.wplw-countdown');
					if (span) span.textContent = m + ':' + s;
				});
			}
			tick();
			setInterval(tick, 1000);
		})();
		</script>
		<?php
	}

	private static function render_overview_tab( array $settings, array $stats, array $geo_meta, ?array $daemon ): void {
		$active_countries = count( array_filter( (array) ( $settings['geo_rules'] ?? array() ) ) );
		?>
		<div class="wplw-grid">
			<div class="wplw-card">
				<div class="wplw-sub">Total Blocked Attacks (PHP L7)</div>
				<div class="wplw-kpi" style="color:#dc2626"><?php echo number_format_i18n( $stats['total_blocked'] ); ?></div>
				<div class="wplw-sub">Geo-blocked: <?php echo number_format_i18n( $stats['geo_blocked'] ); ?></div>
			</div>
			<div class="wplw-card">
				<div class="wplw-sub">JS PoW Challenges Issued</div>
				<div class="wplw-kpi" style="color:#d97706"><?php echo number_format_i18n( $stats['pow_challenged'] ); ?></div>
				<div class="wplw-sub">Self-hosted SHA-256 hashcash</div>
			</div>
			<div class="wplw-card">
				<div class="wplw-sub">Country Rules / Loaded CIDRs</div>
				<div class="wplw-kpi" style="color:#0284c7"><?php echo (int) $active_countries; ?> / <?php echo number_format_i18n( (int) ( $geo_meta['total_v4'] ?? 0 ) ); ?></div>
				<div class="wplw-sub">Last sync: <?php echo esc_html( (string) ( $geo_meta['last_sync'] ?? 'Never' ) ); ?></div>
			</div>
			<div class="wplw-card">
				<div class="wplw-sub">Active IP Bans / Kernel eBPF Drops</div>
				<div class="wplw-kpi" style="color:#7c3aed">
					<?php
					$xdp_drops = $daemon
						? (int) ( $daemon['firewall']['packets_dropped_geo'] ?? 0 ) + (int) ( $daemon['firewall']['packets_dropped_ban'] ?? 0 )
						: 0;
					echo (int) $stats['active_bans'] . ' / ' . number_format_i18n( $xdp_drops );
					?>
				</div>
				<div class="wplw-sub"><?php echo $daemon ? 'Kernel eBPF Connected' : 'Standalone PHP Mode'; ?></div>
			</div>
		</div>

		<div class="wplw-grid">
			<div class="wplw-card">
				<h2>Top Blocked Countries</h2>
				<table class="widefat striped">
					<thead><tr><th>Country</th><th>Events</th></tr></thead>
					<tbody>
					<?php if ( empty( $stats['top_countries'] ) ) : ?>
						<tr><td colspan="2">No country events logged yet.</td></tr>
					<?php else : ?>
						<?php foreach ( $stats['top_countries'] as $row ) : ?>
							<tr><td><?php echo esc_html( WPLW_Countries::flag( $row['country_code'] ) . ' ' . $row['country_code'] ); ?></td><td><?php echo (int) $row['cnt']; ?></td></tr>
						<?php endforeach; ?>
					<?php endif; ?>
					</tbody>
				</table>
			</div>
			<div class="wplw-card">
				<h2>Top Attacked WordPress URIs</h2>
				<table class="widefat striped">
					<thead><tr><th>URI</th><th>Hits</th></tr></thead>
					<tbody>
					<?php if ( empty( $stats['top_attack_uris'] ) ) : ?>
						<tr><td colspan="2">No attacks logged yet.</td></tr>
					<?php else : ?>
						<?php foreach ( $stats['top_attack_uris'] as $row ) : ?>
							<tr><td><code><?php echo esc_html( $row['uri'] ); ?></code></td><td><?php echo (int) $row['cnt']; ?></td></tr>
						<?php endforeach; ?>
					<?php endif; ?>
					</tbody>
				</table>
			</div>
		</div>
		<?php
	}

	private static function render_geo_tab( array $settings, array $geo_meta ): void {
		$rules     = (array) ( $settings['geo_rules'] ?? array() );
		$countries = WPLW_Countries::all();
		$counts    = (array) ( $geo_meta['countries'] ?? array() );
		$next_cron = wp_next_scheduled( 'wplw_daily_geo_sync' );

		// Put blocked/dropped countries first, then challenged/monitored, then explicit allow, then default (alphabetical within each group).
		$priority_of = static function ( string $act ): int {
			switch ( $act ) {
				case 'xdp_drop':
				case 'drop_silent':
				case 'block_403':
					return 0;
				case 'challenge_pow':
				case 'monitor':
					return 1;
				case 'allow':
					return 2;
				default:
					return 3;
			}
		};
		$ordered_codes = array_keys( $countries );
		usort( $ordered_codes, static function ( string $a, string $b ) use ( $rules, $countries, $priority_of ): int {
			$pa = $priority_of( (string) ( $rules[ $a ] ?? 'default' ) );
			$pb = $priority_of( (string) ( $rules[ $b ] ?? 'default' ) );
			if ( $pa !== $pb ) {
				return $pa <=> $pb;
			}
			return strcmp( $countries[ $a ][0], $countries[ $b ][0] );
		} );
		?>
		<div class="wplw-card">
			<div class="wplw-toolbar">
				<div>
					<strong>Automated Country IP Blocking (Free IPdeny Daily Auto-Sync)</strong><br>
					<span class="wplw-sub">
						Cached: <strong><?php echo number_format_i18n( (int) ( $geo_meta['total_v4'] ?? 0 ) ); ?></strong> IPv4 &amp;
						<strong><?php echo number_format_i18n( (int) ( $geo_meta['total_v6'] ?? 0 ) ); ?></strong> IPv6 CIDRs ·
						Last Sync: <?php echo esc_html( (string) ( $geo_meta['last_sync'] ?? 'Never' ) ); ?> ·
						Next Auto-Sync: <?php echo $next_cron ? esc_html( gmdate( 'Y-m-d H:i', $next_cron ) . ' UTC' ) : 'Scheduled daily'; ?>
					</span>
				</div>
				<form method="post">
					<?php wp_nonce_field( 'wplw_admin_nonce', 'wplw_nonce' ); ?>
					<input type="hidden" name="wplw_action" value="sync_geo_now">
					<input type="hidden" name="wplw_tab" value="geo">
					<button class="button button-secondary" type="submit">↻ Sync Country IPs Now</button>
				</form>
			</div>

			<form method="post">
				<?php wp_nonce_field( 'wplw_admin_nonce', 'wplw_nonce' ); ?>
				<input type="hidden" name="wplw_action" value="save_geo">
				<input type="hidden" name="wplw_tab" value="geo">

				<div class="wplw-toolbar">
					<div class="wplw-row">
						<label><strong>Policy Mode:</strong></label>
						<select name="geo_mode">
							<option value="blocklist" <?php selected( $settings['geo_mode'], 'blocklist' ); ?>>Blocklist (block selected countries)</option>
							<option value="allowlist" <?php selected( $settings['geo_mode'], 'allowlist' ); ?>>Allowlist / Geo-Fence (allow ONLY selected)</option>
						</select>
						<label><strong>Admin/Login Allowed ISO-2:</strong></label>
						<input type="text" name="admin_allowed_countries" placeholder="e.g. US, EG (empty = any)" value="<?php echo esc_attr( implode( ', ', (array) $settings['admin_allowed_countries'] ) ); ?>">
					</div>
					<div class="wplw-row">
						<label><input type="checkbox" name="sync_htaccess" value="1" <?php checked( ! empty( $settings['sync_htaccess'] ) ); ?>> Also write Apache <code>.htaccess</code> blocklist</label>
					</div>
				</div>

				<div class="wplw-toolbar" style="background:#fffbeb;border:1px solid #f59e0b">
					<div class="wplw-row">
						<label><input type="checkbox" name="safe_apply_enabled" value="1" <?php checked( ! empty( $settings['safe_apply_default'] ) ); ?>> <strong>Enable Auto-Rollback ("Safe Apply")</strong> if unconfirmed in</label>
						<input type="number" name="safe_apply_minutes" min="1" max="60" value="<?php echo (int) $settings['safe_apply_minutes']; ?>" style="width:65px"> minutes
					</div>
					<button class="button button-primary" type="submit">Save &amp; Sync Country Policy</button>
				</div>

				<p><input type="text" id="wplw-country-filter" placeholder="Filter countries by name or code (e.g. Russia, CN, EG)..." style="width:320px"></p>

				<div class="wplw-country-grid" id="wplw-country-grid">
					<?php foreach ( $ordered_codes as $cc ) :
						$info = $countries[ $cc ];
						$act  = (string) ( $rules[ $cc ] ?? 'default' );
						$is_blocked = in_array( $act, array( 'block_403', 'drop_silent', 'xdp_drop' ), true );
						$cls  = $is_blocked ? 'is-blocked' : ( 'challenge_pow' === $act ? 'is-challenged' : ( 'allow' === $act ? 'is-allowed' : '' ) );
						$c4   = (int) ( $counts[ $cc ]['v4'] ?? 0 );
						$c6   = (int) ( $counts[ $cc ]['v6'] ?? 0 );
						?>
						<div class="wplw-country-tile <?php echo esc_attr( $cls ); ?>" data-search="<?php echo esc_attr( strtolower( $cc . ' ' . $info[0] ) ); ?>">
							<div style="display:flex;justify-content:space-between;align-items:center;gap:6px">
								<strong><?php echo esc_html( WPLW_Countries::flag( $cc ) . ' ' . $info[0] . " ({$cc})" ); ?></strong>
								<?php if ( $is_blocked ) : ?>
									<span class="wplw-badge wplw-badge-danger">BLOCKED</span>
								<?php endif; ?>
							</div>
							<div class="wplw-sub">Cached CIDRs: <?php echo (int) $c4; ?> v4 · <?php echo (int) $c6; ?> v6</div>
							<select name="geo_rules[<?php echo esc_attr( $cc ); ?>]" style="width:100%;margin-top:6px">
								<option value="default" <?php selected( $act, 'default' ); ?>>Default</option>
								<option value="drop_silent" <?php selected( $act, 'drop_silent' ); ?>>Silent Drop (No 403 Reply)</option>
								<option value="xdp_drop" <?php selected( $act, 'xdp_drop' ); ?>>Kernel Drop (eBPF/XDP Silent)</option>
								<option value="block_403" <?php selected( $act, 'block_403' ); ?>>Block (HTTP 403 Page)</option>
								<option value="challenge_pow" <?php selected( $act, 'challenge_pow' ); ?>>JS PoW Bot Challenge</option>
								<option value="monitor" <?php selected( $act, 'monitor' ); ?>>Monitor (Log Only)</option>
								<option value="allow" <?php selected( $act, 'allow' ); ?>>Explicit Allow</option>
							</select>
						</div>
					<?php endforeach; ?>
				</div>
			</form>
		</div>
		<script>
		document.getElementById('wplw-country-filter')?.addEventListener('input', function(e){
			var q = e.target.value.toLowerCase().trim();
			document.querySelectorAll('#wplw-country-grid .wplw-country-tile').forEach(function(tile){
				tile.style.display = (!q || tile.getAttribute('data-search').indexOf(q) !== -1) ? '' : 'none';
			});
		});
		</script>
		<?php
	}

	private static function render_logs_tab(): void {
		$events = WPLW_Database::list_events( 120 );
		?>
		<div class="wplw-card">
			<h2>Recent Security &amp; Blocked Traffic Events</h2>
			<table class="widefat striped">
				<thead><tr><th>Time (UTC)</th><th>IP</th><th>Country</th><th>Request</th><th>Rule</th><th>Action</th><th>Quick Action</th></tr></thead>
				<tbody>
				<?php if ( empty( $events ) ) : ?>
					<tr><td colspan="7">No blocked or monitored security events recorded yet.</td></tr>
				<?php else : ?>
					<?php foreach ( $events as $ev ) : ?>
						<tr>
							<td><?php echo esc_html( $ev['created_at'] ); ?></td>
							<td><code><?php echo esc_html( $ev['client_ip'] ); ?></code></td>
							<td><?php echo $ev['country_code'] ? esc_html( WPLW_Countries::flag( $ev['country_code'] ) . ' ' . $ev['country_code'] ) : '—'; ?></td>
							<td><code><?php echo esc_html( $ev['method'] . ' ' . $ev['uri'] ); ?></code></td>
							<td><code><?php echo esc_html( $ev['rule_id'] ); ?></code> <span class="wplw-sub"><?php echo esc_html( $ev['rule_msg'] ); ?></span></td>
							<td><span class="wplw-badge <?php echo 'monitor' === $ev['action'] ? 'wplw-badge-warn' : 'wplw-badge-danger'; ?>"><?php echo esc_html( $ev['action'] ); ?></span></td>
							<td>
								<form method="post" style="display:inline">
									<?php wp_nonce_field( 'wplw_admin_nonce', 'wplw_nonce' ); ?>
									<input type="hidden" name="wplw_action" value="add_ip">
									<input type="hidden" name="wplw_tab" value="logs">
									<input type="hidden" name="cidr" value="<?php echo esc_attr( $ev['client_ip'] ); ?>">
									<input type="hidden" name="list_type" value="ban">
									<input type="hidden" name="ttl_minutes" value="120">
									<input type="hidden" name="reason" value="Quick-banned from WP logs">
									<button class="button button-small" type="submit">Ban 2h</button>
								</form>
							</td>
						</tr>
					<?php endforeach; ?>
				<?php endif; ?>
				</tbody>
			</table>
		</div>
		<?php
	}

	private static function render_shield_tab( array $settings ): void {
		?>
		<div class="wplw-card">
			<h2>WordPress Hardening, OWASP Rules &amp; Virtual Patching</h2>
			<form method="post">
				<?php wp_nonce_field( 'wplw_admin_nonce', 'wplw_nonce' ); ?>
				<input type="hidden" name="wplw_action" value="save_shield">
				<input type="hidden" name="wplw_tab" value="shield">
				<table class="form-table">
					<tr>
						<th>WAF Mode</th>
						<td>
							<select name="waf_mode">
								<option value="enforce" <?php selected( $settings['waf_mode'], 'enforce' ); ?>>Enforce (Block Attacks)</option>
								<option value="monitor" <?php selected( $settings['waf_mode'], 'monitor' ); ?>>Monitor (Dry-Run Log Only)</option>
								<option value="off" <?php selected( $settings['waf_mode'], 'off' ); ?>>Off (Pass-Through)</option>
							</select>
							<label style="margin-left:16px"><input type="checkbox" name="behind_cdn" value="1" <?php checked( ! empty( $settings['behind_cdn'] ) ); ?>> Site is behind Cloudflare / CDN (read <code>CF-Connecting-IP</code> / <code>X-Forwarded-For</code>)</label>
						</td>
					</tr>
					<tr>
						<th>Core Protections</th>
						<td>
							<?php
							$checks = array(
								'enable_owasp_rules'      => 'OWASP Top 10 L7 Inspection (SQLi, XSS, LFI, RCE, Scanners)',
								'enable_virtual_patches'  => 'WordPress CVE Virtual Patching (WP File Manager, Bricks, Really Simple SSL, RevSlider)',
								'block_xmlrpc'            => 'Block xmlrpc.php',
								'block_user_enum'         => 'Block User Enumeration (?author=N & unauthenticated /wp-json/wp/v2/users)',
								'block_sensitive_files'   => 'Block Sensitive Files (.env, .git, wp-config.php.bak, debug.log)',
								'block_uploads_php'       => 'Block PHP Execution & Disguised PHP Uploads in wp-content/uploads/',
								'login_bruteforce'        => 'Enable wp-login.php Brute-Force & Banned Username Shield',
								'inject_security_headers' => 'Inject Security Headers (nosniff, SAMEORIGIN, strip X-Powered-By)',
								'auto_ban_critical'       => 'Auto-Ban Attacker IPs on Critical Exploits (syncs to eBPF/XDP when connected)',
							);
							foreach ( $checks as $key => $label ) :
								?>
								<label style="display:block;margin-bottom:6px">
									<input type="checkbox" name="<?php echo esc_attr( $key ); ?>" value="1" <?php checked( ! empty( $settings[ $key ] ) ); ?>>
									<?php echo esc_html( $label ); ?>
								</label>
							<?php endforeach; ?>
						</td>
					</tr>
					<tr>
						<th>Login Brute-Force Thresholds</th>
						<td>
							Max failed attempts: <input type="number" name="login_max_attempts" value="<?php echo (int) $settings['login_max_attempts']; ?>" style="width:65px">
							Ban duration (min): <input type="number" name="login_ban_minutes" value="<?php echo (int) $settings['login_ban_minutes']; ?>" style="width:75px">
							Critical auto-ban (min): <input type="number" name="auto_ban_minutes" value="<?php echo (int) $settings['auto_ban_minutes']; ?>" style="width:75px">
						</td>
					</tr>
					<tr>
						<th>Instant-Lockout Banned Usernames</th>
						<td><input type="text" name="banned_usernames" value="<?php echo esc_attr( implode( ', ', (array) $settings['banned_usernames'] ) ); ?>" style="width:360px"></td>
					</tr>
					<tr>
						<th>JS PoW Challenge Difficulty</th>
						<td><input type="number" name="pow_difficulty_bits" min="8" max="22" value="<?php echo (int) $settings['pow_difficulty_bits']; ?>" style="width:70px"> bits (16 = ~150ms in browser)</td>
					</tr>
				</table>
				<button class="button button-primary" type="submit">Save Protection Settings</button>
			</form>
		</div>
		<?php
	}

	private static function render_ips_fim_tab(): void {
		$ips    = WPLW_Database::list_ips();
		$report = get_option( 'wplw_fim_last_report', null );
		?>
		<div class="wplw-card">
			<h2>IP Allowlist &amp; Banlist</h2>
			<form method="post" class="wplw-row" style="margin-bottom:14px">
				<?php wp_nonce_field( 'wplw_admin_nonce', 'wplw_nonce' ); ?>
				<input type="hidden" name="wplw_action" value="add_ip">
				<input type="hidden" name="wplw_tab" value="ips_fim">
				<input type="text" name="cidr" placeholder="IP or CIDR (e.g. 203.0.113.5/32)" required>
				<select name="list_type"><option value="ban">Ban</option><option value="allow">Allowlist</option></select>
				<input type="text" name="reason" placeholder="Reason">
				<input type="number" name="ttl_minutes" value="60" min="0" style="width:80px" title="TTL minutes (0 = permanent)">
				<button class="button button-primary" type="submit">Add Entry</button>
			</form>
			<table class="widefat striped">
				<thead><tr><th>CIDR</th><th>Type</th><th>Source / Reason</th><th>Expires (UTC)</th><th>Action</th></tr></thead>
				<tbody>
				<?php foreach ( $ips as $ip ) : ?>
					<tr>
						<td><code><?php echo esc_html( $ip['cidr'] ); ?></code></td>
						<td><span class="wplw-badge <?php echo 'allow' === $ip['list_type'] ? 'wplw-badge-ok' : 'wplw-badge-danger'; ?>"><?php echo esc_html( $ip['list_type'] ); ?></span></td>
						<td>[<?php echo esc_html( $ip['source'] ); ?>] <?php echo esc_html( $ip['reason'] ); ?></td>
						<td><?php echo $ip['expires_at'] ? esc_html( $ip['expires_at'] ) : 'Permanent'; ?></td>
						<td>
							<form method="post">
								<?php wp_nonce_field( 'wplw_admin_nonce', 'wplw_nonce' ); ?>
								<input type="hidden" name="wplw_action" value="delete_ip">
								<input type="hidden" name="wplw_tab" value="ips_fim">
								<input type="hidden" name="ip_id" value="<?php echo (int) $ip['id']; ?>">
								<button class="button button-small" type="submit">Delete</button>
							</form>
						</td>
					</tr>
				<?php endforeach; ?>
				</tbody>
			</table>
		</div>

		<div class="wplw-card">
			<div class="wplw-toolbar">
				<div>
					<strong>WordPress Core File Integrity Monitor (FIM) &amp; Uploads Malware Scanner</strong><br>
					<span class="wplw-sub">Verifies WordPress core MD5 checksums against official WordPress.org API + scans <code>wp-content/uploads/</code> for rogue PHP &amp; webshells.</span>
				</div>
				<form method="post">
					<?php wp_nonce_field( 'wplw_admin_nonce', 'wplw_nonce' ); ?>
					<input type="hidden" name="wplw_action" value="run_fim_scan">
					<input type="hidden" name="wplw_tab" value="ips_fim">
					<button class="button button-primary" type="submit">🔍 Run FIM &amp; Malware Scan Now</button>
				</form>
			</div>
			<?php if ( is_array( $report ) ) : ?>
				<p>Last scan: <strong><?php echo esc_html( (string) $report['scanned_at'] ); ?></strong> — Checked <strong><?php echo (int) $report['core_checked']; ?></strong> core files &amp; <strong><?php echo (int) $report['uploads_scanned']; ?></strong> upload files.</p>
				<?php if ( empty( $report['findings'] ) ) : ?>
					<p><span class="wplw-badge wplw-badge-ok">✓ All checked core files and uploads look clean!</span></p>
				<?php else : ?>
					<table class="widefat striped">
						<thead><tr><th>Severity</th><th>Category</th><th>File</th><th>Details</th></tr></thead>
						<tbody>
						<?php foreach ( (array) $report['findings'] as $f ) : ?>
							<tr>
								<td><span class="wplw-badge wplw-badge-danger"><?php echo esc_html( strtoupper( $f['severity'] ) ); ?></span></td>
								<td><code><?php echo esc_html( $f['category'] ); ?></code></td>
								<td><code><?php echo esc_html( $f['file'] ); ?></code></td>
								<td><?php echo esc_html( $f['detail'] ); ?></td>
							</tr>
						<?php endforeach; ?>
						</tbody>
					</table>
				<?php endif; ?>
			<?php endif; ?>
		</div>
		<?php
	}

	private static function render_kernel_tab( array $settings, ?array $daemon ): void {
		?>
		<div class="wplw-card">
			<h2>Optional Hybrid Mode: Local Linux Kernel eBPF / XDP Accelerator</h2>
			<p>
				By default, this plugin runs <strong>100% standalone in PHP</strong> on any WordPress host (including shared hosting).
				If you host WordPress on a Linux VPS/server and install the companion <code>wp-local-waf</code> Go + eBPF/XDP daemon,
				connect it below so Country Blocks and IP Bans drop packets at wire speed in the Linux kernel <em>before</em> Nginx/Apache or PHP-FPM even wake up!
			</p>
			<form method="post">
				<?php wp_nonce_field( 'wplw_admin_nonce', 'wplw_nonce' ); ?>
				<input type="hidden" name="wplw_action" value="connect_daemon">
				<input type="hidden" name="wplw_tab" value="kernel">
				<table class="form-table">
					<tr>
						<th>Enable Kernel Daemon Sync</th>
						<td><label><input type="checkbox" name="daemon_enabled" value="1" <?php checked( ! empty( $settings['daemon_enabled'] ) ); ?>> Sync Country Blocking &amp; IP Bans to local <code>wp-local-waf</code> daemon</label></td>
					</tr>
					<tr>
						<th>Local Daemon Admin URL</th>
						<td><input type="url" name="daemon_url" value="<?php echo esc_attr( $settings['daemon_url'] ); ?>" style="width:320px"></td>
					</tr>
					<tr>
						<th>Daemon Credentials</th>
						<td>
							<input type="text" name="daemon_username" value="<?php echo esc_attr( $settings['daemon_username'] ); ?>" placeholder="admin">
							<input type="password" name="daemon_password" placeholder="Daemon password (to authenticate)">
							<input type="text" name="daemon_totp" placeholder="2FA TOTP (optional)" style="width:140px">
						</td>
					</tr>
				</table>
				<button class="button button-primary" type="submit">Save &amp; Connect Kernel Daemon</button>
			</form>
		</div>

		<?php if ( $daemon ) :
			$fw            = (array) ( $daemon['firewall'] ?? array() );
			$cur_block_all = isset( $fw['block_all_ports'] ) ? (bool) $fw['block_all_ports'] : ! empty( $settings['kernel_block_all_ports'] );
			$cur_exempt_22 = isset( $fw['exempt_ssh'] ) ? (bool) $fw['exempt_ssh'] : ( ! isset( $settings['kernel_exempt_ssh'] ) || ! empty( $settings['kernel_exempt_ssh'] ) );
			?>
			<div class="wplw-card">
				<h2>Kernel eBPF Traffic Scope (80/443 vs. All Server Traffic)</h2>
				<p class="wplw-sub" style="margin-bottom:12px">
					Control whether banned IPs and blocked countries are dropped only on web ports (<code>80/443</code>) or across <strong>all incoming server traffic</strong> (port scans, MySQL, FTP, SMTP, UDP &amp; ICMP floods). Your server's own outbound replies (DNS, HTTPS, WordPress.org, apt) are automatically preserved.
				</p>
				<form method="post">
					<?php wp_nonce_field( 'wplw_admin_nonce', 'wplw_nonce' ); ?>
					<input type="hidden" name="wplw_action" value="save_kernel_scope">
					<input type="hidden" name="wplw_tab" value="kernel">
					<table class="form-table">
						<tr>
							<th>Traffic Filtering Scope</th>
							<td>
								<label style="display:block;margin-bottom:8px">
									<input type="checkbox" name="kernel_block_all_ports" value="1" <?php checked( $cur_block_all ); ?>>
									<strong>Block ALL incoming traffic in eBPF/XDP</strong> (not just ports 80/443)
								</label>
								<label style="display:block;margin-bottom:4px">
									<input type="checkbox" name="kernel_exempt_ssh" value="1" <?php checked( $cur_exempt_22 ); ?>>
									Keep <strong>SSH port 22 exempt</strong> (Recommended anti-lockout safety — uncheck only if you want blocked countries/banned IPs dropped on SSH too)
								</label>
							</td>
						</tr>
						<tr>
							<th>Safe-Apply Auto-Rollback</th>
							<td>
								<label>
									<input type="checkbox" name="safe_apply_enabled" value="1" <?php checked( ! empty( $settings['safe_apply_default'] ) ); ?>>
									Auto-rollback if unconfirmed in
								</label>
								<input type="number" name="safe_apply_minutes" min="1" max="60" value="<?php echo (int) $settings['safe_apply_minutes']; ?>" style="width:65px"> minutes
							</td>
						</tr>
					</table>
					<button class="button button-primary" type="submit">Apply Kernel Traffic Scope Live</button>
				</form>
			</div>

			<div class="wplw-card">
				<h2>Live Kernel eBPF / XDP Telemetry <span class="wplw-badge wplw-badge-ok">CONNECTED <?php echo esc_html( (string) ( $daemon['service_version'] ?? '' ) ); ?></span></h2>
				<div class="wplw-grid">
					<div><div class="wplw-sub">Active Kernel Backend</div><div class="wplw-kpi" style="font-size:20px"><?php echo esc_html( (string) ( $fw['backend'] ?? '' ) ); ?></div></div>
					<div>
						<div class="wplw-sub">Active Traffic Scope</div>
						<div class="wplw-kpi" style="font-size:18px">
							<?php echo $cur_block_all ? ( $cur_exempt_22 ? 'ALL Ports (SSH 22 Safe)' : 'ALL Ports (incl. SSH 22)' ) : esc_html( 'Ports [' . implode( ',', (array) ( $fw['protected_ports'] ?? array() ) ) . ']' ); ?>
						</div>
					</div>
					<div><div class="wplw-sub">Kernel Geo Drops</div><div class="wplw-kpi" style="color:#dc2626"><?php echo number_format_i18n( (int) ( $fw['packets_dropped_geo'] ?? 0 ) ); ?></div></div>
					<div><div class="wplw-sub">Kernel Auto-Ban Drops</div><div class="wplw-kpi" style="color:#dc2626"><?php echo number_format_i18n( (int) ( $fw['packets_dropped_ban'] ?? 0 ) ); ?></div></div>
				</div>
			</div>
		<?php endif;
	}
}
