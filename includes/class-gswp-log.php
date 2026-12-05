<?php
/**
 * Logging
 *
 * Every logging call in this plugin used to go straight to wc_get_logger(),
 * which does not exist without WooCommerce. On a site that takes payments
 * through Gravity Forms and has no WooCommerce installed — the configuration
 * this plugin now explicitly supports — those messages were written nowhere at
 * all. That is worst for exactly the messages that matter most: the coverage-gap
 * warning that says a form is being submitted unscored is designed to be loud,
 * and it was silent.
 *
 * This routes everything through one place that always records:
 *
 *  1. WooCommerce's logger when it is available, so existing installs keep the
 *     familiar "gswp" log source;
 *  2. the PHP error log — unconditionally for warnings and errors, not only
 *     under WP_DEBUG, because a security event is worth a line in the server
 *     log on any site;
 *  3. a short in-database tail, so the admin screen can show recent events on a
 *     site that has no log viewer of its own.
 *
 * @package Google_Security_For_WordPress
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class GSWP_Log {

	/**
	 * Option holding the recent-events tail.
	 */
	const TAIL_OPTION = 'gswp_log_tail';

	/**
	 * How many entries the tail keeps.
	 */
	const TAIL_MAX = 50;

	/**
	 * Entries accepted this request but not yet persisted.
	 *
	 * L2: append_tail() used to do a full get_option + update_option per
	 * warning/error line. Warnings are not rare on a busy site (every
	 * fail-open, coverage gap and rejection logs one), and each one rewrote
	 * the whole option. Batching keeps the public API, the stored format and
	 * the 50-cap identical while collapsing a request's worth of appends into
	 * one write at shutdown — with the flush forced early for the cases where
	 * "eventually" is too late: an error line (the ones an operator must not
	 * lose to a fatal), a batch large enough to hit the cap anyway, and while
	 * one of our own cron hooks runs (a long cron request that dies should
	 * not take its log with it).
	 *
	 * Ordering is preserved: the batch is appended in arrival order, and
	 * flushes themselves happen in arrival order.
	 *
	 * @var array<int, array{time:int,level:string,message:string}>
	 */
	private static $batch = array();

	/**
	 * Whether the shutdown flush has been registered this request.
	 *
	 * @var bool
	 */
	private static $flush_registered = false;

	/**
	 * While true, every append persists immediately (set by our cron hooks).
	 *
	 * @var bool
	 */
	private static $immediate = false;

	/**
	 * Record an error: something is wrong and someone should look.
	 *
	 * @param string $message Log message.
	 */
	public static function error( $message ) {
		self::write( 'error', $message );
	}

	/**
	 * Record a warning: an anomaly, a fail-open, a skipped verification.
	 *
	 * @param string $message Log message.
	 */
	public static function warning( $message ) {
		self::write( 'warning', $message );
	}

	/**
	 * Record routine detail. Only written when verbose logging is enabled, and
	 * never added to the tail — the tail is for things worth noticing.
	 *
	 * @param string $message Log message.
	 */
	public static function info( $message ) {
		if ( '1' !== get_option( 'gswp_verbose_logging', '0' ) ) {
			return;
		}

		self::write( 'info', $message, false );
	}

	/**
	 * Write a message to every available sink.
	 *
	 * @param string $level   'error', 'warning' or 'info'.
	 * @param string $message Log message.
	 * @param bool   $tail    Whether to add it to the in-database tail.
	 */
	private static function write( $level, $message, $tail = true ) {
		$message = (string) $message;

		if ( function_exists( 'wc_get_logger' ) ) {
			$logger = wc_get_logger();
			if ( 'error' === $level ) {
				$logger->error( $message, array( 'source' => 'gswp' ) );
			} elseif ( 'warning' === $level ) {
				$logger->warning( $message, array( 'source' => 'gswp' ) );
			} else {
				$logger->info( $message, array( 'source' => 'gswp' ) );
			}
		} elseif ( 'info' !== $level || ( defined( 'WP_DEBUG' ) && WP_DEBUG ) ) {
			// No WooCommerce: warnings and errors always reach the PHP error
			// log, routine detail only under WP_DEBUG.
			error_log( 'GSWP [' . $level . '] ' . $message ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
		}

		if ( $tail ) {
			self::append_tail( $level, $message );
		}
	}

	/**
	 * Append to the recent-events tail.
	 *
	 * L2: queue the entry and persist it in one write per request instead of
	 * one read-modify-write per line. Three situations bypass the batch and
	 * flush on the spot: an error line, a batch that reaches the tail cap, and
	 * a log written while one of this plugin's cron hooks is running (see
	 * begin_immediate). Everything at or above warning still lands in the
	 * option with the same shape and cap as before.
	 *
	 * @param string $level   Severity.
	 * @param string $message Log message.
	 */
	private static function append_tail( $level, $message ) {
		self::$batch[] = array(
			'time'    => time(),
			'level'   => $level,
			'message' => $message,
		);

		if ( ! self::$flush_registered ) {
			self::$flush_registered = true;
			register_shutdown_function( array( __CLASS__, 'flush_tail' ) );
		}

		if ( self::$immediate || 'error' === $level ) {
			self::flush_tail();

			return;
		}

		// Flush once the BATCH itself reaches the cap, so no request ever
		// holds more than TAIL_MAX unsaved lines (the trim to the last 50 at
		// write time lands the stored tail on exactly the rows the old
		// per-append writer would have kept). Deliberately not "stored tail +
		// batch > cap": a stored tail pinned at 50 is the normal state on a
		// busy site, and re-writing it per line is the cost this throttle
		// exists to remove.
		if ( count( self::$batch ) >= self::TAIL_MAX ) {
			self::flush_tail();
		}
	}

	/**
	 * Persist any queued entries to the tail option in one write.
	 *
	 * Runs at shutdown, on the early-flush conditions in append_tail(), and
	 * from any reader (tail()/clear()) so in-request callers keep seeing their
	 * own log lines exactly as before.
	 *
	 * NOTE (pre-existing, unchanged): like the per-line writer this replaces,
	 * flush is a read-modify-write without a lock. Two concurrent requests can
	 * each read the same tail and the later write drops the other's appended
	 * lines. Batching makes that window rarer per writer (one write instead of
	 * many) but does not remove the race; removing it would need a lock this
	 * class has never had, which is out of scope for a behavior-preserving
	 * throttle.
	 */
	public static function flush_tail() {
		if ( empty( self::$batch ) ) {
			return;
		}

		$batch        = self::$batch;
		self::$batch  = array();

		$tail = self::read_tail();

		foreach ( $batch as $entry ) {
			$tail[] = $entry;
		}

		if ( count( $tail ) > self::TAIL_MAX ) {
			$tail = array_slice( $tail, -self::TAIL_MAX );
		}

		update_option( self::TAIL_OPTION, $tail, false );
	}

	/**
	 * Switch this request to immediate tail writes.
	 *
	 * Registered on this plugin's cron hooks in the main plugin file: while a
	 * cron request is running our code, every append persists on the spot so
	 * a long or fatal-prone background run cannot lose entries queued before
	 * it died. One-way for the request — staying immediate afterwards is the
	 * safe direction.
	 */
	public static function begin_immediate() {
		self::$immediate = true;
	}

	/**
	 * The stored tail as an array, tolerant of every shape it can arrive in.
	 *
	 * The option has always been written by update_option() as a PHP array —
	 * the DB stores the serialized form and get_option() hands back an array.
	 * The pre-batching readers, though, collapsed ANY non-array (a JSON string
	 * written by a database tool, a future format change) to array(), silently
	 * discarding the stored tail on the next write. Decode defensively instead:
	 * array as-is, JSON string decoded, anything else an empty tail.
	 *
	 * @return array
	 */
	private static function read_tail() {
		$tail = get_option( self::TAIL_OPTION, array() );

		if ( is_array( $tail ) ) {
			return $tail;
		}

		if ( is_string( $tail ) && '' !== $tail ) {
			$decoded = json_decode( $tail, true );
			if ( is_array( $decoded ) ) {
				return $decoded;
			}
		}

		return array();
	}

	/**
	 * The recent-events tail, newest first.
	 *
	 * @param int $limit Maximum entries to return.
	 * @return array
	 */
	public static function tail( $limit = 25 ) {
		// Persist queued lines first so a reader inside the same request that
		// logged them sees them, exactly as the un-batched writer guaranteed.
		self::flush_tail();

		$tail = self::read_tail();
		$tail = array_reverse( $tail );

		return array_slice( $tail, 0, max( 1, (int) $limit ) );
	}

	/**
	 * Empty the tail.
	 */
	public static function clear() {
		self::$batch = array();
		delete_option( self::TAIL_OPTION );
	}
}
