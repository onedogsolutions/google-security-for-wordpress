<?php
/**
 * Uninstall handler for Google Security for WordPress.
 *
 * WordPress loads this file only when the plugin is deleted from the Plugins
 * screen (or an equivalent delete flow), and only after defining
 * WP_UNINSTALL_PLUGIN. On a multisite network it runs once per site for a
 * per-site delete, and once on the main site for a network-wide delete;
 * gswp_uninstall_run() therefore iterates every blog when the install is a
 * network, so a single network delete still cleans up every site.
 *
 * What gets removed per blog (all of it scoped to the plugin's own
 * `gswp_` prefix — nothing else is touched):
 *
 *  - options: every row whose option_name starts with `gswp_` (settings,
 *    the capped log tail, CDN IP lists, reCAPTCHA keys);
 *  - transients: `_transient_gswp_*` value rows and their
 *    `_transient_timeout_gswp_*` pairs (2FA setup codes/errors, verify
 *    throttles, config-error notices);
 *  - usermeta: every meta_key starting with `gswp_` (2FA secrets/state,
 *    Password Defense markers, foreign-reCAPTCHA and config-error
 *    dismissal flags);
 *  - cron: the plugin's scheduled hooks are cleared with
 *    wp_clear_scheduled_hook() (see the hook list inside
 *    gswp_uninstall_run());
 *  - custom tables: none exist as of 2.33.0 — the drop-list is kept as an
 *    empty documented array for future versions.
 *
 * Keep-data opt-out. Deletion is the default. To delete the plugin while
 * keeping its data (for example to reinstall later with settings intact),
 * set the option BEFORE uninstalling, by any normal means:
 *
 *   wp option update gswp_uninstall_keep_data 1
 *   POST /wp-json/gswp/v1/settings  {"uninstall_keep_data":"1"}
 *
 * The option is checked per blog (multisite: each site opts itself out
 * independently). When it is '1' on a blog, nothing on that blog is
 * deleted — including the option itself, so a later delete also keeps the
 * data until it is unset.
 *
 * Dry runs. gswp_uninstall_run( true ) returns the same counts using only
 * SELECT COUNT(*) queries and wp_next_scheduled() reads; it performs no
 * write of any kind, which is how this cleanup can be audited on a live
 * site without uninstalling anything.
 *
 * @package Google_Security_For_WordPress
 */

// Standard uninstall guard: this file may only run from WordPress's own
// uninstall flow.
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

// Belt-and-braces context guard: never execute outside a WordPress request.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! function_exists( 'gswp_uninstall_run' ) ) {
	/**
	 * Delete (or, with $dry_run, count) everything this plugin stored.
	 *
	 * The single home of uninstall cleanup: uninstall.php calls it with
	 * false; tests and operators call it with true to preview. Multisite
	 * aware: on a network it walks get_sites() with
	 * switch_to_blog()/restore_current_blog() and cleans each blog.
	 *
	 * Cron hooks cleared here — the complete set of wp_schedule_* hooks in
	 * the codebase (grep of includes/ + main file):
	 *   - gswp_refresh_cdn_ips      (GSWP_Client_IP::CDN_REFRESH_HOOK)
	 *   - gswp_alerts_digest_event  (GSWP_Alerts::DIGEST_HOOK)
	 * Log trimming is write-time (capped gswp_log_tail), so there is no
	 * log-prune cron to clear.
	 *
	 * @param bool $dry_run When true, count only — no writes at all.
	 * @return array {
	 *     Aggregate across every blog visited.
	 *
	 *     @type int    $options_matched  Options whose name starts with gswp_
	 *                                    (transient rows are counted
	 *                                    separately; they never match the
	 *                                    gswp_ prefix because their names
	 *                                    start with an underscore).
	 *     @type int    $transients       gswp_ transient value rows
	 *                                    (_transient_gswp_*); their
	 *                                    _transient_timeout_ pairs are
	 *                                    counted/deleted alongside.
	 *     @type int    $usermeta_matched Usermeta rows whose key starts with
	 *                                    gswp_.
	 *     @type array  $cron_hooks       Hook names scheduled on at least one
	 *                                    blog (the ones deletion will clear).
	 *     @type array  $kept_blogs       blog_ids where gswp_uninstall_keep_data
	 *                                    === '1' skipped all deletion.
	 *     @type bool   $deleted          True when at least one blog actually
	 *                                    deleted (always false for dry runs).
	 * }
	 */
	function gswp_uninstall_run( $dry_run = false ) {
		global $wpdb;

		$wpdb->hide_errors();

		// Rows per DELETE pass, so a site with a huge option table never
		// faces one unbounded query.
		$chunk_size = 1000;

		// Custom tables to drop (unprefixed names). None exist as of 2.33.0 —
		// verified against the live options/tables baseline. If a future
		// version creates tables, list them here; they are dropped after
		// options/usermeta/cron on blogs that do not keep their data.
		$gswp_tables = array();

		// Every wp_schedule_* hook the plugin uses (see docblock).
		$cron_hooks = array(
			'gswp_refresh_cdn_ips',
			'gswp_alerts_digest_event',
		);

		$result = array(
			'options_matched'  => 0,
			'transients'       => 0,
			'usermeta_matched' => 0,
			'cron_hooks'       => array(),
			'kept_blogs'       => array(),
			'deleted'          => false,
		);

		/**
		 * LIKE patterns for the prefix scans.
		 *
		 * $wpdb->esc_like() backslash-escapes `%`, `_` and `\` so the
		 * underscore inside the prefix is a literal character instead of the
		 * single-character wildcard — the same escaping WP core applies to
		 * prefix-based option/transient queries (e.g. the Site-Transient and
		 * autoload sweeps in wp-admin/includes/upgrade.php). MySQL and
		 * MariaDB treat backslash as the implicit LIKE escape character, so
		 * no ESCAPE clause is required. Each pattern below evaluates to:
		 *
		 *   gswp\_%                      -> gswp_<anything>
		 *   \_transient\_gswp\_%         -> _transient_gswp_<anything>
		 *   \_transient\_timeout\_gswp\_% -> _transient_timeout_gswp_<anything>
		 */
		$option_like  = $wpdb->esc_like( 'gswp_' ) . '%';
		$transient_like = $wpdb->esc_like( '_transient_gswp_' ) . '%';
		$timeout_like = $wpdb->esc_like( '_transient_timeout_gswp_' ) . '%';
		$meta_like    = $wpdb->esc_like( 'gswp_' ) . '%';

		// On a network, clean every blog; the current one needs no switch.
		// Note (P4-6): a SITE-level delete of the plugin file removes the
		// shared code for the whole network, so sweeping every blog matches
		// WP's own file-deletion semantics. Per-blog keep-data is honored
		// inside the loop, but usermeta is network-wide: one blog without a
		// keep flag can still clear 2FA meta that a keeping blog would have
		// retained. Set gswp_uninstall_keep_data on any blog you want
		// protected before deleting, or network-detect first.
		$switch = is_multisite();
		$blogs  = array( get_current_blog_id() );
		if ( $switch ) {
			$blogs = array();
			foreach ( get_sites( array( 'number' => 0 ) ) as $site ) {
				$blogs[] = (int) $site->blog_id;
			}
		}

		foreach ( $blogs as $blog_id ) {
			if ( $switch ) {
				switch_to_blog( $blog_id );
			}

			// Keep-data opt-out, checked per blog: an '1' here means the
			// operator asked to keep this blog's data, so the rest of the
			// loop body (every write) is skipped — including dropping the
			// option itself, which is how the flag survives to apply again.
			$kept = '1' === (string) get_option( 'gswp_uninstall_keep_data', '0' );

			// ---- Counts (SELECT only — safe in both modes). ----

			$result['options_matched'] += (int) $wpdb->get_var(
				$wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE %s", $option_like )
			);
			$result['transients']      += (int) $wpdb->get_var(
				$wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE %s", $transient_like )
			);
			$result['usermeta_matched'] += (int) $wpdb->get_var(
				$wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->usermeta} WHERE meta_key LIKE %s", $meta_like )
			);

			// Scheduled cron events on this blog.
			foreach ( $cron_hooks as $hook ) {
				if ( false !== wp_next_scheduled( $hook ) && ! in_array( $hook, $result['cron_hooks'], true ) ) {
					$result['cron_hooks'][] = $hook;
				}
			}

			if ( $dry_run || $kept ) {
				if ( $kept ) {
					$result['kept_blogs'][] = $blog_id;
				}
				if ( $switch ) {
					restore_current_blog();
				}
				continue;
			}

			// ---- Deletion (chunked; timeout rows first so no orphaned
			// timeout ever outlives its value row). ----

			foreach ( array( $timeout_like, $transient_like, $option_like ) as $like ) {
				while ( true ) {
					$affected = (int) $wpdb->query(
						$wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s LIMIT %d", $like, $chunk_size )
					);
					// <chunk (0, or false/-1 on a non-MySQL driver that
					// rejects DELETE..LIMIT) ends the sweep.
					if ( $affected < $chunk_size ) {
						break;
					}
				}
			}

			while ( true ) {
				$affected = (int) $wpdb->query(
					$wpdb->prepare( "DELETE FROM {$wpdb->usermeta} WHERE meta_key LIKE %s LIMIT %d", $meta_like, $chunk_size )
				);
				if ( $affected < $chunk_size ) {
					break;
				}
			}

			// Scheduled events. wp_clear_scheduled_hook() drops every queued
			// instance of the hook on this blog (since WP 5.7 it delegates to
			// wp_unschedule_hook(), which also covers pending events).
			foreach ( $cron_hooks as $hook ) {
				wp_clear_scheduled_hook( $hook );
			}

			foreach ( $gswp_tables as $gswp_table ) {
				// Single-table DROP of a plugin-owned, code-constant name.
				$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}{$gswp_table}" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			}

			// The keep-data option is dropped last (and only here: blogs that
			// kept their data kept the flag — see the check above).
			delete_option( 'gswp_uninstall_keep_data' );

			// The raw SQL above bypasses the object cache, and alloptions in
			// particular still holds the rows just removed. A per-blog cache
			// flush is the accepted uninstall-time reset; the alternative
			// (delete_option per row) re-populates alloptions per call and is
			// needlessly heavy for a bulk sweep.
			wp_cache_flush();

			// This branch always mutates (cron clear + cache flush) even
			// when the LIKE sweeps matched zero rows.
			$result['deleted'] = true;

			if ( $switch ) {
				restore_current_blog();
			}
		}

		return $result;
	}
}

gswp_uninstall_run( false );
