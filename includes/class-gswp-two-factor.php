<?php
/**
 * Two-Factor Authentication
 *
 * Adds TOTP (Google Authenticator) two-factor authentication to WordPress
 * logins. Users enrol from their profile screen by scanning a QR code (or
 * entering the setup key manually) and confirming a code. Once enrolled, a
 * second-factor challenge is interposed after the password check on every
 * interactive login. Backup codes provide recovery when the authenticator app
 * is unavailable.
 *
 * The challenge flow mirrors the approach used by the WordPress "Two-Factor"
 * feature plugin: on a successful primary login (`wp_login`) the freshly issued
 * auth cookie is cleared and an interstitial is shown; the cookie is only
 * (re)issued once the second factor is verified.
 *
 * @package Google_Security_For_WordPress
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class GSWP_Two_Factor {

	const META_ENABLED     = 'gswp_2fa_enabled';
	const META_SECRET      = 'gswp_2fa_secret';
	const META_PENDING     = 'gswp_2fa_pending_secret';
	const META_BACKUP      = 'gswp_2fa_backup_codes';
	const META_LAST_TS     = 'gswp_2fa_last_timestep';
	const META_LOGIN_NONCE = 'gswp_2fa_login_nonce';

	/** Versioned envelope prefix marking an encrypted secret meta (see M3). */
	const SECRET_PREFIX = 'enc:v1:';

	/** User meta storing the normalized host a secret was enrolled on. */
	const META_ORIGIN = 'gswp_2fa_origin';

	/** Cookie carrying the single-use token for an in-progress challenge. */
	const COOKIE_PENDING = 'gswp_2fa_pending';

	/** Readable (non-HTTP-only) flag cookie that tells the front-end script a
	 * challenge is pending so it can open the code popup. Carries no secret. */
	const COOKIE_FLAG = 'gswp_2fa_challenge';

	/** Transient key prefix storing the pending login behind that token. */
	const PENDING_PREFIX = 'gswp_2fa_pending_';

	/** Transient key prefix storing failed verification attempts per user/IP. */
	const FAILED_PREFIX = 'gswp_2fa_failed_';

	/** Maximum failed verification attempts before a temporary throttle. */
	const FAILED_MAX = 10;

	/** How long a failed-attempt throttle lasts. */
	const FAILED_TTL = 900;

	/** How long an unfinished challenge stays valid. */
	const PENDING_TTL = 300; // 5 * MINUTE_IN_SECONDS.

	/** Cookie holding a trusted-browser token, formatted "user_id|token". */
	const COOKIE_TRUSTED = 'gswp_2fa_trusted';

	/** User meta storing hashed trusted-browser records. */
	const META_TRUSTED = 'gswp_2fa_trusted_devices';

	/** User meta storing when the enrolment grace period started for a user. */
	const META_GRACE_START = 'gswp_2fa_grace_start';

	/** User meta recording which foreign origin already triggered a one-time
	 * grace-clock reset, so a persistent site move doesn't reset it forever. */
	const META_GRACE_RESET_ORIGIN = 'gswp_2fa_grace_reset_origin';

	/** How long a trusted browser may skip the second factor. */
	const TRUSTED_TTL = 2592000; // 30 * DAY_IN_SECONDS.

	/** Maximum remembered browsers kept per user. */
	const TRUSTED_MAX = 10;

	/** Whether the non-production bypass has already been logged this
	 * request, so one deliberate posture never fills the log. */
	private static $bypass_logged = false;

	/**
	 * Constructor. Registers hooks only when the feature is enabled.
	 */
	public function __construct() {
		if ( ! self::is_feature_enabled() ) {
			return;
		}

		// Second-factor enforcement. Blocking at `authenticate` (after the
		// password and reCAPTCHA checks) holds the login uniformly across every
		// entry point — wp-login.php, the WooCommerce My Account form, and AJAX
		// logins such as the PowerPack module — without any redirect. The code
		// is then collected by a popup that completes the login over AJAX.
		add_filter( 'authenticate', array( $this, 'enforce_second_factor' ), 100, 3 );
		// Block XML-RPC password logins for enrolled accounts. Runs after the
		// password/reCAPTCHA/Account Defender checks and just before the
		// interactive challenge at priority 100 (which XML-RPC can't answer).
		add_filter( 'authenticate', array( $this, 'block_non_interactive' ), 99, 3 );
		// Optionally disable application passwords for users in 2FA-enforced
		// roles, so REST/XML-RPC can't bypass the second factor with a single
		// credential. Off by default; scoped per-user via the core filter.
		add_filter( 'wp_is_application_passwords_available_for_user', array( $this, 'restrict_app_passwords' ), 10, 2 );
		// AJAX endpoint the popup posts the code to.
		add_action( 'wp_ajax_nopriv_gswp_2fa_verify', array( $this, 'ajax_verify' ) );
		add_action( 'wp_ajax_gswp_2fa_verify', array( $this, 'ajax_verify' ) );
		// Load the popup assets on wp-login.php and on logged-out front-end pages
		// (where a login form — My Account, PowerPack, etc. — may live).
		add_action( 'login_enqueue_scripts', array( $this, 'enqueue_modal_assets' ) );
		add_action( 'wp_enqueue_scripts', array( $this, 'maybe_enqueue_modal_assets' ) );

		// Profile enrolment UI.
		add_action( 'show_user_profile', array( $this, 'render_profile_section' ) );
		add_action( 'edit_user_profile', array( $this, 'render_profile_section' ) );
		add_action( 'personal_options_update', array( $this, 'save_profile' ) );
		add_action( 'edit_user_profile_update', array( $this, 'save_profile' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_profile_assets' ) );

		// Role-based enforcement.
		add_action( 'admin_init', array( $this, 'maybe_enforce_setup' ) );

		// A security posture this consequential is never invisible: while
		// the non-production bypass matches this host, every admin sees why.
		add_action( 'admin_notices', array( $this, 'maybe_render_bypass_notice' ) );

		// Revoke remembered browsers when the password is reset, so a stolen or
		// shared credential cannot ride an old trusted-device cookie.
		add_action( 'after_password_reset', array( $this, 'forget_all_devices' ), 10, 1 );
	}

	/**
	 * Whether users may mark a browser as trusted to skip the second factor.
	 *
	 * @return bool
	 */
	public static function remember_enabled() {
		return self::is_feature_enabled() && '1' === get_option( 'gswp_2fa_remember', '1' );
	}

	/**
	 * Whether application passwords are blocked for users in enforced roles.
	 *
	 * When on, users whose role requires two-factor authentication cannot
	 * create or authenticate with application passwords (REST API / XML-RPC),
	 * closing the single-credential bypass — except for accounts on the
	 * exemption list. Off by default. Tied to the master switch so disabling
	 * the feature site-wide also lifts this block.
	 *
	 * @return bool
	 */
	public static function app_password_block_enabled() {
		return self::is_feature_enabled() && '1' === get_option( 'gswp_2fa_block_app_passwords', '0' );
	}

	/**
	 * Whether a user is exempt from the application-password block.
	 *
	 * The exemption list holds logins of accounts that must keep
	 * application-password access even in an enforced role (e.g. a service
	 * account used by a REST integration such as an MCP server). The exemption
	 * re-allows application passwords only; the account still faces the
	 * interactive second factor and every other control.
	 *
	 * @param WP_User $user User being checked.
	 * @return bool
	 */
	public static function is_app_password_exempt( $user ) {
		if ( ! ( $user instanceof WP_User ) ) {
			return false;
		}

		$raw = get_option( 'gswp_2fa_app_password_exempt_users', '' );
		if ( is_array( $raw ) ) {
			// Tolerate an array written by external tooling (WP-CLI etc.);
			// the REST route always stores a comma-separated string.
			$raw = implode( ',', array_map( 'strval', $raw ) );
		}
		$raw = (string) $raw;
		if ( '' === $raw ) {
			return false;
		}

		$exempt = array_filter( array_map( 'trim', explode( ',', strtolower( $raw ) ) ) );

		return in_array( strtolower( $user->user_login ), $exempt, true );
	}

	/**
	 * Filter callback: withdraw application-password availability for users in
	 * an enforced role when the block is on (unless they are exempt).
	 *
	 * Only ever narrows an already-true availability — it returns the incoming
	 * value rather than a hard `true`, so it composes with other plugins that
	 * disable application passwords.
	 *
	 * @param bool    $available Whether application passwords are available.
	 * @param WP_User $user      The user being checked.
	 * @return bool
	 */
	public function restrict_app_passwords( $available, $user ) {
		if ( ! $available || ! ( $user instanceof WP_User ) || ! self::app_password_block_enabled() ) {
			return $available;
		}

		// With the second factor intentionally off on this host, blocking
		// application passwords would protect nothing — it would only break
		// the staging tooling it exists beside. Stays blocked everywhere the
		// challenge is live.
		if ( self::second_factor_bypassed() ) {
			return $available;
		}

		if ( self::is_app_password_exempt( $user ) ) {
			return $available;
		}

		return ! self::role_is_enforced( $user->ID );
	}

	/**
	 * Whether a user's role requires two-factor authentication.
	 *
	 * @param int $user_id User ID.
	 * @return bool
	 */
	public static function role_is_enforced( $user_id ) {
		$enforced = get_option( 'gswp_2fa_enforced_roles', array() );
		if ( empty( $enforced ) || ! is_array( $enforced ) ) {
			return false;
		}

		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return false;
		}

		return (bool) array_intersect( (array) $user->roles, $enforced );
	}

	/**
	 * Force users in an enforced role to set up 2FA before using the admin.
	 *
	 * Only the profile screen (where enrolment happens) remains reachable until
	 * the user has enrolled. Default settings enforce no roles, so this is inert
	 * unless an administrator opts a role in.
	 */
	public function maybe_enforce_setup() {
		if ( wp_doing_ajax() || ( defined( 'DOING_CRON' ) && DOING_CRON ) ) {
			return;
		}

		// A host with the non-production bypass never nags for enrolment:
		// the challenge itself is skipped there, so a forced-setup redirect
		// would lock the admin for no security benefit, and the grace clock
		// must not be stamped on throwaway clones.
		if ( self::second_factor_bypassed() ) {
			return;
		}

		$user_id = get_current_user_id();
		if ( ! $user_id || self::user_has_2fa( $user_id ) || ! self::role_is_enforced( $user_id ) ) {
			return;
		}

		// A secret enrolled on a different site (e.g. a staging clone) leaves
		// the user "unenrolled" here (see secret_is_foreign()) and its stale
		// grace clock, copied along with everything else, may already be past
		// its deadline. Give the user a fresh window on the new site instead
		// of an instant lockout, once per detected move.
		$this->maybe_reset_grace_for_moved_secret( $user_id );

		// Grace period: give newly enforced users time to enrol before locking
		// the admin. During the window they see a countdown notice instead of
		// being redirected; after the deadline the hard redirect below applies.
		$deadline = $this->grace_deadline( $user_id );
		if ( $deadline && time() < $deadline ) {
			add_action(
				'admin_notices',
				function () use ( $deadline ) {
					$this->render_grace_notice( $deadline );
				}
			);
			return;
		}

		// Let the enrolment screen itself load.
		global $pagenow;
		if ( in_array( $pagenow, array( 'profile.php' ), true ) ) {
			return;
		}

		wp_safe_redirect( add_query_arg( 'gswp_2fa_required', '1', admin_url( 'profile.php' ) ) . '#gswp-2fa' );
		exit;
	}

	/**
	 * The Unix timestamp when a user's enrolment grace period ends.
	 *
	 * The clock starts the first time enforcement applies to the user (their
	 * first admin visit while unenrolled in an enforced role), so users hired
	 * or opted in later get the same full window as everyone else.
	 *
	 * @param int $user_id User ID.
	 * @return int Deadline timestamp, or 0 when no grace period is configured.
	 */
	private function grace_deadline( $user_id ) {
		$days = (int) get_option( 'gswp_2fa_grace_days', '14' );
		if ( $days <= 0 ) {
			return 0;
		}

		$start = (int) get_user_meta( $user_id, self::META_GRACE_START, true );
		if ( $start <= 0 ) {
			$start = time();
			update_user_meta( $user_id, self::META_GRACE_START, $start );
		}

		return $start + ( $days * DAY_IN_SECONDS );
	}

	/**
	 * Grant a fresh grace window when a user's secret turns out to be foreign.
	 *
	 * Runs once per detected origin mismatch (tracked via
	 * `META_GRACE_RESET_ORIGIN`) so a persistent site move doesn't keep
	 * resetting the clock forever — that would let an enforced user stay
	 * unenrolled indefinitely.
	 *
	 * @param int $user_id User ID.
	 */
	private function maybe_reset_grace_for_moved_secret( $user_id ) {
		if ( ! self::env_binding_enabled() ) {
			return;
		}

		$origin = (string) get_user_meta( $user_id, self::META_ORIGIN, true );
		if ( '' === $origin || $origin === self::current_site_origin() ) {
			return;
		}

		$already_reset_for = (string) get_user_meta( $user_id, self::META_GRACE_RESET_ORIGIN, true );
		if ( $already_reset_for === $origin ) {
			return;
		}

		delete_user_meta( $user_id, self::META_GRACE_START );
		update_user_meta( $user_id, self::META_GRACE_RESET_ORIGIN, $origin );
	}

	/**
	 * Render the enrolment-countdown notice shown during the grace period.
	 *
	 * @param int $deadline Unix timestamp when the grace period ends.
	 */
	private function render_grace_notice( $deadline ) {
		$days_left = max( 1, (int) ceil( ( $deadline - time() ) / DAY_IN_SECONDS ) );
		$date      = date_i18n( get_option( 'date_format' ), $deadline );
		$url       = admin_url( 'profile.php' ) . '#gswp-2fa';
		?>
		<div class="notice notice-warning">
			<p>
				<strong><?php esc_html_e( 'Two-factor authentication is required for your account.', 'google-security-for-wordpress' ); ?></strong>
				<?php
				echo esc_html(
					sprintf(
						/* translators: 1: number of days remaining, 2: localized deadline date. */
						_n(
							'You have %1$d day left to set it up (deadline: %2$s). After that, access to the dashboard will be restricted until it is enabled.',
							'You have %1$d days left to set it up (deadline: %2$s). After that, access to the dashboard will be restricted until it is enabled.',
							$days_left,
							'google-security-for-wordpress'
						),
						$days_left,
						$date
					)
				);
				?>
				<a href="<?php echo esc_url( $url ); ?>" class="button button-primary" style="margin-left:8px;vertical-align:baseline;"><?php esc_html_e( 'Set up now', 'google-security-for-wordpress' ); ?></a>
			</p>
		</div>
		<?php
	}

	/**
	 * Persistent admin notice while the non-production bypass is active.
	 */
	public function maybe_render_bypass_notice() {
		if ( ! self::second_factor_bypassed() || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		echo '<div class="notice notice-warning"><p><strong>'
			. esc_html__( 'Two-factor enforcement is bypassed on this host.', 'google-security-for-wordpress' )
			. '</strong> '
			. esc_html(
				sprintf(
					/* translators: 1: current host, 2: matching rule. */
					__( 'The non-production policy matched host "%1$s" (rule: %2$s). Enrolled users sign in here with their password alone; enrolment data is untouched and enforcement resumes on any host that does not match. Adjust this under the Two-Factor section of this plugin\'s settings.', 'google-security-for-wordpress' ),
					self::current_site_origin(),
					self::bypass_reason()
				)
			)
			. '</p></div>';
	}

	/**
	 * Whether the two-factor feature is enabled site-wide.
	 *
	 * @return bool
	 */
	public static function is_feature_enabled() {
		return '1' === get_option( 'gswp_2fa_enabled', '1' );
	}

	/**
	 * Whether a user has an active second factor.
	 *
	 * Also refuses a secret enrolled on a different site (see
	 * `secret_is_foreign()`) — a database clone (e.g. a staging copy) carries
	 * the enrolled user's TOTP secret with it, and without this check the same
	 * authenticator code would work on both the original and the clone.
	 *
	 * @param int $user_id User ID.
	 * @return bool
	 */
	public static function user_has_2fa( $user_id ) {
		if ( ! self::is_feature_enabled() ) {
			return false;
		}

		if ( '1' !== get_user_meta( $user_id, self::META_ENABLED, true )
			|| '' === self::get_user_secret( $user_id, self::META_SECRET ) ) {
			return false;
		}

		if ( self::secret_is_foreign( $user_id ) ) {
			self::log_foreign_once( $user_id );
			return false;
		}

		return true;
	}

	/**
	 * Whether environment (origin-host) binding is active.
	 *
	 * Tied to the master switch, same as `remember_enabled()`.
	 *
	 * @return bool
	 */
	public static function env_binding_enabled() {
		return self::is_feature_enabled() && '1' === get_option( 'gswp_2fa_env_binding', '1' );
	}

	/**
	 * Whether the second factor is intentionally bypassed on this host.
	 *
	 * Clone detection (`secret_is_foreign()`) answers "was this secret
	 * enrolled elsewhere?" — which says nothing about a box that enrolls
	 * its own users, carries unstamped legacy enrolments, or whose options
	 * were never rewritten off the production host. This is the explicit
	 * operator-side answer to "this host is not production; drop the second
	 * factor here": core's non-production `WP_ENVIRONMENT_TYPE` (set
	 * deliberately in wp-config on staging boxes) or a host pattern the
	 * operator listed. The bypass only suppresses enforcement — enrolment
	 * data is never touched — and fires only when the current host itself
	 * matches, so the settings travel safely inside a cloned production
	 * database and every fresh clone self-disables by hostname.
	 *
	 * @return bool
	 */
	public static function second_factor_bypassed() {
		return '' !== self::bypass_reason();
	}

	/**
	 * Why the bypass fires here, or '' when it does not.
	 *
	 * Cached per request. Returns 'environment:<type>' or 'host:<pattern>'.
	 * An unset environment type (core's default is 'production') and an
	 * empty pattern list both mean "no bypass" — production posture is the
	 * default for every signal, and each signal must be opted into.
	 *
	 * @return string
	 */
	public static function bypass_reason() {
		static $reason = null;
		if ( null !== $reason ) {
			return $reason;
		}
		$reason = '';

		if ( ! self::is_feature_enabled() ) {
			return $reason;
		}

		if ( '1' === get_option( 'gswp_2fa_bypass_nonprod_env', '1' ) && function_exists( 'wp_get_environment_type' ) ) {
			$env = wp_get_environment_type();
			if ( in_array( $env, array( 'development', 'staging', 'local' ), true ) ) {
				$reason = 'environment:' . $env;
				return $reason;
			}
		}

		$patterns = self::bypass_host_patterns();
		if ( ! empty( $patterns ) ) {
			$host = self::current_site_origin();
			if ( '' !== $host ) {
				foreach ( $patterns as $pattern ) {
					if ( fnmatch( $pattern, $host ) ) {
						$reason = 'host:' . $pattern;
						return $reason;
					}
				}
			}
		}

		return $reason;
	}

	/**
	 * The stored non-production host patterns.
	 *
	 * Values are normalized at save time by `sanitize_bypass_hosts()`.
	 *
	 * @return array List of lowercase fnmatch patterns (may be empty).
	 */
	public static function bypass_host_patterns() {
		$stored = (string) get_option( 'gswp_2fa_bypass_hosts', '' );
		if ( '' === trim( $stored ) ) {
			return array();
		}

		return array_values( array_filter( array_map( 'trim', explode( ',', $stored ) ) ) );
	}

	/**
	 * Normalize a pasted host list into the stored canonical form.
	 *
	 * Accepts commas/spaces/newlines, tolerates full URLs, lowercases,
	 * drops a leading "www." (the site-origin identity ignores it), keeps
	 * only characters a host pattern can legitimately contain, and refuses
	 * the bare wildcards ('*', '*.*', 'www.*') that would match the
	 * production host too.
	 *
	 * @param mixed $raw Raw list from the settings UI.
	 * @return string Comma-separated canonical patterns.
	 */
	public static function sanitize_bypass_hosts( $raw ) {
		$patterns = array();
		foreach ( preg_split( '/[\s,]+/', strtolower( (string) $raw ) ) as $pattern ) {
			if ( '' === $pattern ) {
				continue;
			}
			$host = wp_parse_url( $pattern, PHP_URL_HOST );
			if ( $host ) {
				$pattern = $host;
			}
			$pattern = preg_replace( '/[^a-z0-9.\-*_]/', '', $pattern );
			if ( 0 === strpos( $pattern, 'www.' ) ) {
				$pattern = substr( $pattern, 4 );
			}
			if ( '' === $pattern || '*' === $pattern || '*.*' === $pattern ) {
				continue;
			}
			$patterns[] = $pattern;
		}

		return implode( ',', array_unique( $patterns ) );
	}

	/**
	 * Log the bypass once per request, naming the host and the rule that
	 * fired. Silence is what made the clone detection undiagnosable on live
	 * boxes; this decision never goes unnoticed again.
	 */
	private static function log_bypass_once() {
		if ( self::$bypass_logged || ! class_exists( 'GSWP_Log' ) ) {
			return;
		}
		self::$bypass_logged = true;
		GSWP_Log::warning(
			sprintf(
				'2FA: second factor bypassed on host "%s" (rule: %s) - enrolled users sign in here with their password alone by policy. If this is not a non-production box, clear the non-production bypass settings immediately.',
				self::current_site_origin(),
				self::bypass_reason()
			)
		);
	}

	/**
	 * Note once per user per request that a stored secret reads as foreign,
	 * so "why is 2FA not asking on this clone?" is answerable from the log.
	 *
	 * @param int $user_id User ID.
	 */
	private static function log_foreign_once( $user_id ) {
		static $logged = array();
		if ( isset( $logged[ $user_id ] ) || ! class_exists( 'GSWP_Log' ) ) {
			return;
		}
		$logged[ $user_id ] = true;
		GSWP_Log::warning(
			sprintf(
				'2FA: the secret for user %d was enrolled on "%s", not this site ("%s") - treated as unenrolled here (cloned or moved database). The user signs in with their password and must re-enrol to re-arm the second factor on this host.',
				(int) $user_id,
				(string) get_user_meta( $user_id, self::META_ORIGIN, true ),
				self::current_site_origin()
			)
		);
	}

	/**
	 * The normalized host identity of the current site.
	 *
	 * Host only (scheme and port ignored) with a leading "www." stripped, so an
	 * http->https switch or a nonstandard dev port never counts as a move.
	 * Filterable for setups (e.g. domain-mapped multisite, a reverse proxy that
	 * rewrites the host) where `home_url()` isn't the right identity to bind to.
	 *
	 * @return string
	 */
	public static function current_site_origin() {
		$host = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		$host = strtolower( $host );
		if ( 0 === strpos( $host, 'www.' ) ) {
			$host = substr( $host, 4 );
		}

		/**
		 * Filter the site identity that a 2FA secret is bound to.
		 *
		 * @param string $host Normalized host.
		 */
		return apply_filters( 'gswp_2fa_site_origin', $host );
	}

	/**
	 * Whether a user's stored secret was enrolled on a different site.
	 *
	 * A secret with no recorded origin (enrolled before this check existed) is
	 * grandfathered in as not-foreign until the upgrade backfill or the next
	 * enrolment stamps one.
	 *
	 * @param int $user_id User ID.
	 * @return bool
	 */
	private static function secret_is_foreign( $user_id ) {
		if ( ! self::env_binding_enabled() ) {
			return false;
		}

		$origin = (string) get_user_meta( $user_id, self::META_ORIGIN, true );
		if ( '' === $origin ) {
			return false;
		}

		return $origin !== self::current_site_origin();
	}

	/* ---------------------------------------------------------------------
	 * Login challenge
	 * ------------------------------------------------------------------- */

	/**
	 * Hold an enrolled user's login until the second factor is supplied.
	 *
	 * Runs on `authenticate` after the password (and reCAPTCHA) checks. When the
	 * user has 2FA and the login is interactive, it arms a single-use pending
	 * token (cookie + transient) and returns a WP_Error to block the sign-in.
	 * Because this fires inside wp_signon() for every entry point, no auth cookie
	 * is ever issued without the second factor — closing the AJAX bypass — and
	 * nothing is rendered or redirected, so front-end forms can't fatal. The
	 * popup then collects the code and completes the login via ajax_verify().
	 *
	 * @param null|WP_User|WP_Error $user     Auth result so far.
	 * @param string                $username Username (unused).
	 * @param string                $password Password (unused).
	 * @return null|WP_User|WP_Error
	 */
	public function enforce_second_factor( $user, $username, $password ) {
		if ( ! ( $user instanceof WP_User ) || ! self::user_has_2fa( $user->ID ) ) {
			return $user;
		}

		// Non-production bypass: on a host the operator declared staging or
		// local, enrolled users sign in with their password alone — no
		// pending challenge is armed and no Account Defender 2FA annotation
		// is written, because there is no challenge to annotate.
		if ( self::second_factor_bypassed() ) {
			self::log_bypass_once();
			return $user;
		}

		// Programmatic logins can't answer an interactive challenge. XML-RPC
		// password logins are blocked outright by block_non_interactive();
		// application-password logins (REST or XML-RPC) are governed by
		// restrict_app_passwords() when that block is enabled, and otherwise —
		// like cron logins — are left to authenticate normally (by design).
		if ( wp_doing_cron()
			|| ( defined( 'REST_REQUEST' ) && REST_REQUEST )
			|| ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) ) {
			return $user;
		}

		// A browser the user previously chose to trust skips the second factor
		// for the trust window — unless Account Defender flagged this login as
		// suspicious, in which case the challenge is always required.
		if ( $this->is_trusted_device( $user->ID ) && ! $this->step_up_forced() ) {
			return $user;
		}

		// wp-login.php uses `redirect_to`; WooCommerce/PowerPack use `redirect`.
		if ( isset( $_REQUEST['redirect_to'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			$redirect_to = wp_unslash( $_REQUEST['redirect_to'] ); // phpcs:ignore WordPress.Security.NonceVerification
		} elseif ( isset( $_REQUEST['redirect'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			$redirect_to = wp_unslash( $_REQUEST['redirect'] ); // phpcs:ignore WordPress.Security.NonceVerification
		} else {
			$redirect_to = '';
		}
		$rememberme = ! empty( $_REQUEST['rememberme'] ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended

		// Account Defender: record that the password was correct and a 2FA
		// challenge was started, carrying the assessment name into the held login
		// so the eventual pass/fail can annotate the same assessment.
		$assessment_name = '';
		if ( class_exists( 'GSWP_Account_Defender' ) && GSWP_Account_Defender::is_active() ) {
			$assessment_name = GSWP_Account_Defender::current_assessment_name();
			GSWP_Account_Defender::annotate( $assessment_name, '', array( 'CORRECT_PASSWORD', 'INITIATED_TWO_FACTOR' ) );
		}

		$this->store_pending_login( $user->ID, $redirect_to, $rememberme, $assessment_name );

		return new WP_Error(
			'gswp_2fa_required',
			__( 'Enter the code from your authenticator app to finish signing in.', 'google-security-for-wordpress' )
		);
	}

	/**
	 * Verify the popup's submitted code and complete the login (AJAX).
	 *
	 * Authorised by the single-use pending cookie token (so a password check
	 * must have already succeeded); the TOTP/backup code is the second factor.
	 */
	public function ajax_verify() {
		$pending = $this->get_pending_login();
		$user    = $pending ? get_user_by( 'id', $pending['user_id'] ) : false;

		if ( ! $user || ! self::user_has_2fa( $user->ID ) ) {
			$this->clear_pending_login();
			wp_send_json_error( __( 'Your session expired. Please sign in again.', 'google-security-for-wordpress' ) );
		}

		// Cap guesses against the held login before requiring a fresh sign-in.
		if ( isset( $pending['attempts'] ) && (int) $pending['attempts'] >= 5 ) {
			$this->clear_pending_login();
			wp_send_json_error( __( 'Too many attempts. Please sign in again.', 'google-security-for-wordpress' ) );
		}

		// Cross-token throttle: re-submitting the password mints a fresh pending
		// login, so the per-token attempt cap alone cannot bound guesses against
		// an account. Refuse further guesses until the cooldown expires.
		if ( $this->is_throttled( $user->ID ) ) {
			$this->clear_pending_login();
			wp_send_json_error( __( 'Too many failed verification attempts. Please try again later.', 'google-security-for-wordpress' ) );
		}

		$assessment_name = isset( $pending['assessment_name'] ) ? (string) $pending['assessment_name'] : '';

		$code = isset( $_POST['code'] ) ? sanitize_text_field( wp_unslash( $_POST['code'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		// Count the attempt before checking the code so concurrent submissions
		// cannot all observe the same pre-increment attempts value.
		$this->bump_pending_attempts( $pending );
		if ( ! $this->verify_user_code( $user->ID, $code ) ) {
			$this->record_failed_attempt( $user->ID );
			$this->annotate_2fa( $assessment_name, '', array( 'FAILED_TWO_FACTOR' ) );
			wp_send_json_error( __( 'Invalid verification code. Please try again.', 'google-security-for-wordpress' ) );
		}

		$this->clear_failed_attempts( $user->ID );

		// Second factor verified: a strong legitimacy signal for Account Defender.
		$this->annotate_2fa( $assessment_name, 'LEGITIMATE', array( 'PASSED_TWO_FACTOR' ) );

		// Second factor verified: consume the pending login and sign the user in.
		$rememberme = ! empty( $pending['rememberme'] );
		$default    = user_can( $user, 'manage_options' ) ? admin_url() : home_url( '/' );
		$redirect   = ! empty( $pending['redirect_to'] ) ? $pending['redirect_to'] : $default;
		$redirect   = wp_validate_redirect( $redirect, $default );

		$this->clear_pending_login();
		wp_set_auth_cookie( $user->ID, $rememberme );

		// Optionally trust this browser so it can skip the second factor for the
		// trust window. Set before the JSON body is sent so the cookie sticks.
		$remember_device = isset( $_POST['remember_device'] ) && '1' === $_POST['remember_device']; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		if ( $remember_device && self::remember_enabled() ) {
			$this->remember_device( $user->ID );
		}

		wp_send_json_success( array( 'redirect' => $redirect ) );
	}

	/**
	 * Block programmatic (XML-RPC) logins for enrolled users.
	 *
	 * @param null|WP_User|WP_Error $user     Auth result so far.
	 * @param string                $username Username.
	 * @param string                $password Password.
	 * @return null|WP_User|WP_Error
	 */
	public function block_non_interactive( $user, $username, $password ) {
		if ( ! ( $user instanceof WP_User ) ) {
			return $user;
		}

		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST && self::user_has_2fa( $user->ID ) && ! self::second_factor_bypassed() ) {
			return new WP_Error(
				'gswp_2fa_required',
				__( 'Two-factor authentication is required for this account. XML-RPC login is disabled.', 'google-security-for-wordpress' )
			);
		}

		return $user;
	}

	/* ---------------------------------------------------------------------
	 * Code-entry popup assets
	 * ------------------------------------------------------------------- */

	/**
	 * Enqueue the popup assets on logged-out front-end pages.
	 *
	 * Loaded ahead of any login so the script is already present to detect a
	 * challenge — including AJAX logins (e.g. PowerPack) that never reload.
	 */
	public function maybe_enqueue_modal_assets() {
		if ( is_user_logged_in() ) {
			return;
		}
		$this->enqueue_modal_assets();
	}

	/**
	 * Register, enqueue, and localise the code-entry popup script and styles.
	 */
	public function enqueue_modal_assets() {
		if ( wp_script_is( 'gswp-2fa-modal', 'enqueued' ) ) {
			return;
		}

		wp_enqueue_style(
			'gswp-2fa-modal',
			GSWP_PLUGIN_URL . 'assets/css/gswp-2fa-modal.css',
			array(),
			GSWP_VERSION
		);

		wp_enqueue_script(
			'gswp-2fa-modal',
			GSWP_PLUGIN_URL . 'assets/js/gswp-2fa-modal.js',
			array(),
			GSWP_VERSION,
			true
		);

		wp_localize_script(
			'gswp-2fa-modal',
			'gswp2fa',
			array(
				'ajaxUrl'         => admin_url( 'admin-ajax.php' ),
				'flagCookie'      => self::COOKIE_FLAG,
				'home'            => home_url( '/' ),
				'rememberEnabled' => self::remember_enabled(),
				'i18n'            => array(
					'title'    => __( 'Two-Factor Authentication', 'google-security-for-wordpress' ),
					'desc'     => __( 'Enter the 6-digit code from your authenticator app. You can also enter a backup code.', 'google-security-for-wordpress' ),
					'label'    => __( 'Authentication code', 'google-security-for-wordpress' ),
					'verify'   => __( 'Verify', 'google-security-for-wordpress' ),
					'cancel'   => __( 'Cancel', 'google-security-for-wordpress' ),
					'empty'    => __( 'Enter your authentication code.', 'google-security-for-wordpress' ),
					'invalid'  => __( 'Invalid verification code. Please try again.', 'google-security-for-wordpress' ),
					'remember' => __( 'Remember this browser for 30 days', 'google-security-for-wordpress' ),
				),
			)
		);
	}

	/* ---------------------------------------------------------------------
	 * Secret encryption at rest (M3)
	 *
	 * TOTP secrets are stored in an 'enc:v1:' envelope, keyed with
	 * hash('sha256', wp_salt('auth') . '|gswp-2fa-secret|' . blog_id, true).
	 * A database compromise then yields ciphertext, not reusable
	 * authenticator seeds.
	 *
	 * Engine order (see crypto_engine()): sodium_crypto_secretbox
	 * (XChaCha20-Poly1305, envelope base64( nonce[24] . ciphertext )) is
	 * preferred; hosts without sodium fall back to openssl AES-256-GCM
	 * (envelope base64( iv[12] . tag[16] . ciphertext )). Decryption tries
	 * sodium first, then openssl, so a host that gains or loses sodium
	 * degrades fail-closed (the owner re-enrols) instead of breaking.
	 *
	 * Salt-rotation consequence: the key is derived from the `auth` salt, so
	 * rotating salts (or cloning usermeta onto a site with different keys)
	 * makes every envelope fail its auth-tag check; decrypt_secret() then
	 * returns '' and callers treat the user as having no secret configured,
	 * so users must re-enrol from their profile. This is deliberately
	 * fail-closed — a ciphertext is NEVER treated as a plaintext secret.
	 *
	 * If no usable AEAD engine exists (neither sodium nor OpenSSL) encryption
	 * is skipped entirely (metas are written as plaintext exactly as before),
	 * so an unusual host is never corrupted; a single GSWP_Log::info() notes
	 * it per request.
	 * ------------------------------------------------------------------- */

	/** Set once per request when encryption is skipped for a missing engine. */
	private static $no_openssl_logged = false;

	/**
	 * Whether a stored meta value carries any encryption envelope prefix.
	 *
	 * @param string $value Stored meta value.
	 * @return bool
	 */
	private static function secret_is_encrypted( $value ) {
		return 0 === strpos( (string) $value, self::SECRET_PREFIX );
	}

	/**
	 * Which AEAD engine this host actually supports for secret encryption.
	 *
	 * Probed once per request: sodium's secretbox first (libsodium is present
	 * on virtually all modern WordPress hosts and cannot misreport), then
	 * openssl AES-256-GCM — a live canary encrypt, because some FPM builds
	 * list ciphers their registry then refuses. Returns '' when neither
	 * works; the caller then stores plaintext exactly as before.
	 *
	 * @return string 'sodium' | 'openssl' | ''
	 */
	private static function crypto_engine() {
		static $engine = null;
		if ( null !== $engine ) {
			return $engine;
		}
		if ( function_exists( 'sodium_crypto_secretbox' ) && defined( 'SODIUM_CRYPTO_SECRETBOX_NONCEBYTES' ) ) {
			$engine = 'sodium';
			return $engine;
		}
		if ( function_exists( 'openssl_encrypt' ) ) {
			$canary_tag = '';
			$canary     = @openssl_encrypt( 'canary', 'aes-256-gcm', str_repeat( 'k', 32 ), OPENSSL_RAW_DATA, str_repeat( 'i', 12 ), $canary_tag );
			$engine     = ( false !== $canary ) ? 'openssl' : '';
			return $engine;
		}
		$engine = '';
		return $engine;
	}

	/**
	 * Storage key derived from site secrets; never stored or logged.
	 *
	 * @return string Raw 32-byte SHA-256 key.
	 */
	private static function secret_key() {
		return hash( 'sha256', wp_salt( 'auth' ) . '|gswp-2fa-secret|' . get_current_blog_id(), true );
	}

	/**
	 * Encrypt a secret for storage.
	 *
	 * Values that are empty or already enveloped pass through unchanged, so
	 * encryption is idempotent. Returns plaintext (logging once per request)
	 * when no AEAD engine works, or '' on an unexpected provider failure —
	 * a half-encrypted value is never written.
	 *
	 * Envelope: 'enc:v1:' . algorithm marker ('s' sodium secretbox:
	 * base64( nonce[24] . ciphertext ); 'o' AES-256-GCM: base64( iv[12] .
	 * tag[16] . ciphertext )).
	 *
	 * @param string $plain Raw Base32 secret.
	 * @return string 'enc:v1:'-enveloped ciphertext, or $plain unchanged.
	 */
	private static function encrypt_secret( $plain ) {
		$plain = (string) $plain;
		if ( '' === $plain || self::secret_is_encrypted( $plain ) ) {
			return $plain;
		}

		$engine = self::crypto_engine();

		if ( 'sodium' === $engine ) {
			$nonce  = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
			$cipher = sodium_crypto_secretbox( $plain, $nonce, self::secret_key() );
			if ( is_string( $cipher ) && '' !== $cipher ) {
				return self::SECRET_PREFIX . 's' . base64_encode( $nonce . $cipher );
			}
			return $plain;
		}

		if ( 'openssl' === $engine ) {
			$iv     = random_bytes( 12 );
			$tag    = '';
			$cipher = openssl_encrypt( $plain, 'aes-256-gcm', self::secret_key(), OPENSSL_RAW_DATA, $iv, $tag );
			if ( false === $cipher || '' === $tag ) {
				// Keep the previous behaviour rather than writing a corrupt value.
				return $plain;
			}
			return self::SECRET_PREFIX . 'o' . base64_encode( $iv . $tag . $cipher );
		}

		self::log_no_crypto_once();
		return $plain;
	}

	/**
	 * Decrypt a stored secret.
	 *
	 * @param string $stored Raw meta value.
	 * @return string Raw Base32 secret; '' for empty values and for envelopes
	 *                that fail authentication (tampered value, an envelope
	 *                written by an engine this host lost, or a rotated salt —
	 *                see the section docblock above). A legacy value without
	 *                the prefix is returned unchanged (plaintext
	 *                passthrough until it is lazily re-encrypted).
	 */
	private static function decrypt_secret( $stored ) {
		$stored = (string) $stored;
		if ( '' === $stored ) {
			return '';
		}
		if ( ! self::secret_is_encrypted( $stored ) ) {
			return $stored;
		}

		$algo = substr( $stored, strlen( self::SECRET_PREFIX ), 1 );
		$raw  = base64_decode( substr( $stored, strlen( self::SECRET_PREFIX ) + 1 ), true );

		if ( 's' === $algo ) {
			// Engine/constant availability MUST be checked before the
			// constant is evaluated: on PHP 8 an undefined-constant read in
			// a later || operand still throws (adversarial review P4-1).
			if ( ! function_exists( 'sodium_crypto_secretbox_open' ) || ! defined( 'SODIUM_CRYPTO_SECRETBOX_NONCEBYTES' ) || ! is_string( $raw ) || strlen( $raw ) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ) {
				return ''; // Malformed envelope or engine gone — fail closed.
			}
			$plain = sodium_crypto_secretbox_open( substr( $raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ), substr( $raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ), self::secret_key() );
			return false === $plain ? '' : $plain;
		}

		if ( 'o' === $algo ) {
			if ( ! is_string( $raw ) || strlen( $raw ) < 28 || ! function_exists( 'openssl_decrypt' ) ) {
				return ''; // Malformed envelope — fail closed.
			}
			$iv     = substr( $raw, 0, 12 );
			$tag    = substr( $raw, 12, 16 );
			$cipher = substr( $raw, 28 );
			$plain  = openssl_decrypt( $cipher, 'aes-256-gcm', self::secret_key(), OPENSSL_RAW_DATA, $iv, $tag );
			return false === $plain ? '' : $plain;
		}

		return ''; // Unknown envelope version — fail closed.
	}

	/**
	 * Read a secret meta and return the usable raw secret.
	 *
	 * Single accessor for META_SECRET / META_PENDING: transparently decrypts
	 * envelopes, passes legacy plaintext through, and returns '' when no
	 * secret is configured OR when an envelope fails authentication, so a
	 * corrupted value is never mistaken for a working secret.
	 *
	 * @param int    $user_id User ID.
	 * @param string $meta    META_SECRET or META_PENDING.
	 * @return string
	 */
	private static function get_user_secret( $user_id, $meta ) {
		$stored = (string) get_user_meta( $user_id, $meta, true );
		$plain  = self::decrypt_secret( $stored );
		if ( '' === $plain && self::secret_is_encrypted( $stored ) ) {
			// A present envelope that fails authentication means a rotated
			// salt, a cloned usermeta row, or tampering: verification is
			// fail-closed, but authentication strength silently drops for
			// non-enforced users, so the operator must be able to see it
			// (adversarial review P4-3). Once per user per request.
			static $warned = array();
			if ( ! isset( $warned[ $user_id ] ) && class_exists( 'GSWP_Log' ) ) {
				$warned[ $user_id ] = true;
				GSWP_Log::warning( sprintf( '2FA: stored secret for user %d failed envelope authentication (rotated salts, cloned database, or tampering) - that user must re-enrol from their profile before the second factor works again.', (int) $user_id ) );
			}
		}
		return $plain;
	}

	/**
	 * Lazy migration: rewrite a still-plaintext secret meta as ciphertext.
	 *
	 * Only ever called from successful paths (admin setup render, and a
	 * successful challenge verify), so a wrong code never triggers writes.
	 * One UPDATE, and a no-op when the value is already encrypted or OpenSSL
	 * is unavailable.
	 *
	 * @param int    $user_id User ID.
	 * @param string $meta    Meta key being migrated.
	 * @param string $plain   Raw secret just read from that meta.
	 */
	private static function maybe_reencrypt_secret( $user_id, $meta, $plain ) {
		if ( '' === $plain || '' === self::crypto_engine() ) {
			return;
		}

		$stored = (string) get_user_meta( $user_id, $meta, true );
		if ( '' === $stored || self::secret_is_encrypted( $stored ) ) {
			return;
		}

		update_user_meta( $user_id, $meta, self::encrypt_secret( $plain ) );
	}

	/**
	 * Note once per request that secrets stay unencrypted (no OpenSSL).
	 */
	private static function log_no_crypto_once() {
		if ( self::$no_openssl_logged || ! class_exists( 'GSWP_Log' ) ) {
			return;
		}
		self::$no_openssl_logged = true;

		GSWP_Log::info( '2FA: no AEAD engine available (neither sodium nor OpenSSL AES-256-GCM works on this host) - TOTP secrets are being stored unencrypted.' );
	}

	/**
	 * Verify a submitted code against the user's TOTP secret or backup codes.
	 *
	 * The stored secret is read through get_user_secret(): an envelope that
	 * fails authentication yields '' and verification fails closed. On a
	 * successful match a legacy plaintext secret is re-encrypted in place.
	 *
	 * @param int    $user_id User ID.
	 * @param string $code    Submitted code.
	 * @return bool
	 */
	private function verify_user_code( $user_id, $code ) {
		$secret = self::get_user_secret( $user_id, self::META_SECRET );
		if ( '' === $secret ) {
			return false;
		}

		$last_ts = (int) get_user_meta( $user_id, self::META_LAST_TS, true );
		$matched = GSWP_TOTP::verify( $secret, $code, 1, $last_ts > 0 ? $last_ts : null );

		if ( false !== $matched ) {
			// Record the matched step so the same code cannot be replayed.
			update_user_meta( $user_id, self::META_LAST_TS, $matched );
			// Lazy migration: the second factor proved genuine, so persist a
			// legacy plaintext secret as ciphertext — exactly one extra
			// UPDATE, and never on a failed attempt.
			self::maybe_reencrypt_secret( $user_id, self::META_SECRET, $secret );
			return true;
		}

		if ( $this->consume_backup_code( $user_id, $code ) ) {
			self::maybe_reencrypt_secret( $user_id, self::META_SECRET, $secret );
			return true;
		}

		return false;
	}

	/* ---------------------------------------------------------------------
	 * Pending login (ties a challenge to a successful password check)
	 * ------------------------------------------------------------------- */

	/**
	 * The cookie path used for the pending-challenge cookies.
	 *
	 * Broad enough to be sent on both wp-login.php and front-end forms.
	 *
	 * @return string
	 */
	private function cookie_path() {
		return ( defined( 'COOKIEPATH' ) && COOKIEPATH ) ? COOKIEPATH : '/';
	}

	/**
	 * Persist an in-progress login behind a single-use cookie token.
	 *
	 * The token is unguessable and the cookie is HTTP-only, so it can only be
	 * issued by a successful password login; an attacker cannot forge their way
	 * to a victim's challenge (and the code itself is still required). A separate
	 * readable flag cookie (no secret) signals the front-end popup to open.
	 *
	 * @param int    $user_id         User ID.
	 * @param string $redirect_to     Post-login redirect target.
	 * @param bool   $rememberme      Whether "remember me" was set.
	 * @param string $assessment_name Account Defender assessment to annotate later.
	 */
	private function store_pending_login( $user_id, $redirect_to, $rememberme, $assessment_name = '' ) {
		$token = wp_generate_password( 32, false );

		set_transient(
			self::PENDING_PREFIX . $token,
			array(
				'user_id'         => (int) $user_id,
				'redirect_to'     => (string) $redirect_to,
				'rememberme'      => (bool) $rememberme,
				'attempts'        => 0,
				'assessment_name' => (string) $assessment_name,
			),
			self::PENDING_TTL
		);

		$this->set_pending_cookies( $token, time() + self::PENDING_TTL );

		// Make the token readable within the same request (e.g. AJAX logins).
		$_COOKIE[ self::COOKIE_PENDING ] = $token;
		$_COOKIE[ self::COOKIE_FLAG ]    = '1';
	}

	/**
	 * Emit (or expire) the pending-challenge cookies.
	 *
	 * SameSite=Lax is the CSRF defence: a cross-site POST to the verify endpoint
	 * won't carry the token, so the unguessable HTTP-only token can only be
	 * presented by a same-site request that followed a real password login. This
	 * is deliberately not a WP nonce, which a page cache (e.g. FlyingPress) would
	 * serve stale on logged-out pages.
	 *
	 * @param string $token   Token value ('1'/empty when expiring).
	 * @param int    $expires Unix expiry timestamp.
	 */
	private function set_pending_cookies( $token, $expires ) {
		if ( headers_sent() ) {
			return;
		}

		$base = array(
			'expires'  => $expires,
			'path'     => $this->cookie_path(),
			'domain'   => COOKIE_DOMAIN,
			'secure'   => is_ssl(),
			'httponly' => true,
			'samesite' => 'Lax',
		);

		setcookie( self::COOKIE_PENDING, $token, $base );

		// The flag carries no secret and must be readable by the popup script.
		$base['httponly'] = false;
		setcookie( self::COOKIE_FLAG, '' === $token ? '' : '1', $base );
	}

	/**
	 * Read the pending login for the current request's cookie token.
	 *
	 * @return array|false Pending login data, or false when absent/expired.
	 */
	private function get_pending_login() {
		$token = isset( $_COOKIE[ self::COOKIE_PENDING ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ self::COOKIE_PENDING ] ) ) : '';
		if ( '' === $token ) {
			return false;
		}

		$data = get_transient( self::PENDING_PREFIX . $token );
		if ( ! is_array( $data ) || empty( $data['user_id'] ) ) {
			return false;
		}

		return $data;
	}

	/**
	 * Consume the pending login: delete its transient and expire the cookie.
	 */
	private function clear_pending_login() {
		$token = isset( $_COOKIE[ self::COOKIE_PENDING ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ self::COOKIE_PENDING ] ) ) : '';
		if ( '' !== $token ) {
			delete_transient( self::PENDING_PREFIX . $token );
		}

		$this->set_pending_cookies( '', time() - YEAR_IN_SECONDS );

		unset( $_COOKIE[ self::COOKIE_PENDING ], $_COOKIE[ self::COOKIE_FLAG ] );
	}

	/**
	 * Record a failed verification attempt against the current pending login.
	 *
	 * @param array $pending Current pending-login data.
	 */
	private function bump_pending_attempts( $pending ) {
		$token = isset( $_COOKIE[ self::COOKIE_PENDING ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ self::COOKIE_PENDING ] ) ) : '';
		if ( '' === $token ) {
			return;
		}
		$pending['attempts'] = isset( $pending['attempts'] ) ? (int) $pending['attempts'] + 1 : 1;
		set_transient( self::PENDING_PREFIX . $token, $pending, self::PENDING_TTL );
	}

	/**
	 * Transient key for failed 2FA attempts from the current client address.
	 *
	 * Uses the plugin's trusted-proxy-aware IP resolver when available so a
	 * spoofed forwarding header cannot pick a fresh throttle bucket at will.
	 *
	 * @return string Transient key, or '' when no address is known.
	 */
	private function failed_ip_key() {
		$ip = class_exists( 'GSWP_Client_IP' )
			? GSWP_Client_IP::get()
			: ( isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '' );

		return '' !== $ip ? self::FAILED_PREFIX . 'ip_' . md5( $ip ) : '';
	}

	/**
	 * Whether failed verification attempts have reached the throttle.
	 *
	 * @param int $user_id User whose second factor is being guessed.
	 * @return bool True when further guesses should be refused for now.
	 */
	private function is_throttled( $user_id ) {
		if ( (int) get_transient( self::FAILED_PREFIX . (int) $user_id ) >= self::FAILED_MAX ) {
			return true;
		}

		$ip_key = $this->failed_ip_key();

		return '' !== $ip_key && (int) get_transient( $ip_key ) >= self::FAILED_MAX;
	}

	/**
	 * Record one failed second-factor verification attempt.
	 *
	 * @param int $user_id User whose second factor failed.
	 */
	private function record_failed_attempt( $user_id ) {
		$user_key = self::FAILED_PREFIX . (int) $user_id;
		set_transient( $user_key, (int) get_transient( $user_key ) + 1, self::FAILED_TTL );

		$ip_key = $this->failed_ip_key();
		if ( '' !== $ip_key ) {
			set_transient( $ip_key, (int) get_transient( $ip_key ) + 1, self::FAILED_TTL );
		}
	}

	/**
	 * Clear the account's failed-attempt counter after a verified code.
	 *
	 * The address-scoped counter is left to expire on its own so one valid
	 * account cannot be used to reset a shared-IP guessing meter.
	 *
	 * @param int $user_id User who verified successfully.
	 */
	private function clear_failed_attempts( $user_id ) {
		delete_transient( self::FAILED_PREFIX . (int) $user_id );
	}

	/**
	 * Forward a two-factor outcome annotation to Account Defender, when active.
	 *
	 * @param string   $name       Assessment resource name.
	 * @param string   $annotation Annotation enum or '' to omit.
	 * @param string[] $reasons    Reason enum values.
	 */
	private function annotate_2fa( $name, $annotation, $reasons ) {
		if ( '' === $name || ! class_exists( 'GSWP_Account_Defender' ) || ! GSWP_Account_Defender::is_active() ) {
			return;
		}

		GSWP_Account_Defender::annotate( $name, $annotation, $reasons );
	}

	/**
	 * Flag a self-service 2FA enable/disable for Account Defender annotation.
	 *
	 * The profile save fires before the account-modification assessment is made
	 * (core runs edit_user, and our assessment hook, after this), so the outcome
	 * is annotated later at profile_update from this flag rather than inline.
	 *
	 * @param string $type 'enabled' or 'disabled'.
	 */
	private function note_account_defender_2fa( $type ) {
		if ( class_exists( 'GSWP_Account_Defender' ) && GSWP_Account_Defender::events_active() ) {
			GSWP_Account_Defender::note_2fa_change( $type );
		}
	}

	/* ---------------------------------------------------------------------
	 * Trusted browsers ("remember this browser")
	 * ------------------------------------------------------------------- */

	/**
	 * Whether the current request carries a valid trusted-browser cookie.
	 *
	 * The cookie holds "user_id|token"; only the token's HMAC is stored, so the
	 * plaintext cookie can be matched but never derived from the database. The
	 * cookie is bound to the user it was issued to, so it can only waive the
	 * second factor for that same account.
	 *
	 * @param int $user_id User being authenticated.
	 * @return bool
	 */
	private function is_trusted_device( $user_id ) {
		if ( ! self::remember_enabled() ) {
			return false;
		}

		$raw = isset( $_COOKIE[ self::COOKIE_TRUSTED ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ self::COOKIE_TRUSTED ] ) ) : '';
		if ( '' === $raw || false === strpos( $raw, '|' ) ) {
			return false;
		}

		list( $cookie_uid, $token ) = explode( '|', $raw, 2 );
		if ( (int) $cookie_uid !== (int) $user_id || '' === $token ) {
			return false;
		}

		$devices = get_user_meta( $user_id, self::META_TRUSTED, true );
		if ( ! is_array( $devices ) || empty( $devices ) ) {
			return false;
		}

		$now     = time();
		$hash    = $this->hash_token( $token );
		$matched = false;
		$changed = false;

		foreach ( $devices as $index => $device ) {
			// Drop malformed or expired records as we go.
			if ( empty( $device['hash'] ) || empty( $device['expires'] ) || $device['expires'] < $now ) {
				unset( $devices[ $index ] );
				$changed = true;
				continue;
			}
			if ( hash_equals( (string) $device['hash'], $hash ) ) {
				$matched = true;
			}
		}

		if ( $changed ) {
			update_user_meta( $user_id, self::META_TRUSTED, array_values( $devices ) );
		}

		return $matched;
	}

	/**
	 * Trust the current browser: store a hashed token and set the cookie.
	 *
	 * @param int $user_id User to trust this browser for.
	 */
	private function remember_device( $user_id ) {
		$token   = wp_generate_password( 64, false );
		$devices = get_user_meta( $user_id, self::META_TRUSTED, true );
		if ( ! is_array( $devices ) ) {
			$devices = array();
		}

		$now = time();

		// Prune expired records before adding the new one.
		foreach ( $devices as $index => $device ) {
			if ( empty( $device['expires'] ) || $device['expires'] < $now ) {
				unset( $devices[ $index ] );
			}
		}

		$devices[] = array(
			'hash'    => $this->hash_token( $token ),
			'expires' => $now + self::TRUSTED_TTL,
			'created' => $now,
			'ua'      => substr( hash( 'sha256', isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '' ), 0, 16 ),
		);

		// Keep only the most recent trusted browsers to bound the meta size.
		$devices = array_slice( array_values( $devices ), -self::TRUSTED_MAX );

		update_user_meta( $user_id, self::META_TRUSTED, $devices );

		$this->set_trusted_cookie( $user_id . '|' . $token, $now + self::TRUSTED_TTL );
	}

	/**
	 * Number of a user's currently valid (unexpired) trusted browsers.
	 *
	 * @param int $user_id User ID.
	 * @return int
	 */
	public static function trusted_device_count( $user_id ) {
		$devices = get_user_meta( $user_id, self::META_TRUSTED, true );
		if ( ! is_array( $devices ) ) {
			return 0;
		}

		$now   = time();
		$count = 0;
		foreach ( $devices as $device ) {
			if ( ! empty( $device['expires'] ) && $device['expires'] >= $now ) {
				$count++;
			}
		}

		return $count;
	}

	/**
	 * Forget every remembered browser for a user (revocation).
	 *
	 * @param WP_User|int $user User object (from after_password_reset) or ID.
	 */
	public function forget_all_devices( $user ) {
		$user_id = $user instanceof WP_User ? $user->ID : (int) $user;
		if ( ! $user_id ) {
			return;
		}

		delete_user_meta( $user_id, self::META_TRUSTED );

		if ( get_current_user_id() === $user_id ) {
			$this->clear_trusted_cookie();
		}
	}

	/**
	 * HMAC a trusted-device token with the site's auth salt for storage/lookup.
	 *
	 * @param string $token Raw cookie token.
	 * @return string Hex HMAC.
	 */
	private function hash_token( $token ) {
		return hash_hmac( 'sha256', $token, wp_salt( 'auth' ) );
	}

	/**
	 * Emit the trusted-browser cookie (HTTP-only, Secure, SameSite=Lax).
	 *
	 * @param string $value   Cookie value ("user_id|token").
	 * @param int    $expires Unix expiry timestamp.
	 */
	private function set_trusted_cookie( $value, $expires ) {
		if ( headers_sent() ) {
			return;
		}

		setcookie(
			self::COOKIE_TRUSTED,
			$value,
			array(
				'expires'  => $expires,
				'path'     => $this->cookie_path(),
				'domain'   => COOKIE_DOMAIN,
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);

		$_COOKIE[ self::COOKIE_TRUSTED ] = $value;
	}

	/**
	 * Expire the trusted-browser cookie on the current browser.
	 */
	private function clear_trusted_cookie() {
		if ( ! headers_sent() ) {
			setcookie(
				self::COOKIE_TRUSTED,
				'',
				array(
					'expires'  => time() - YEAR_IN_SECONDS,
					'path'     => $this->cookie_path(),
					'domain'   => COOKIE_DOMAIN,
					'secure'   => is_ssl(),
					'httponly' => true,
					'samesite' => 'Lax',
				)
			);
		}

		unset( $_COOKIE[ self::COOKIE_TRUSTED ] );
	}

	/**
	 * Whether Account Defender has forced a 2FA step-up for this request.
	 *
	 * @return bool
	 */
	private function step_up_forced() {
		return class_exists( 'GSWP_Account_Defender' )
			&& GSWP_Account_Defender::is_active()
			&& GSWP_Account_Defender::should_force_2fa();
	}

	/* ---------------------------------------------------------------------
	 * Backup codes
	 * ------------------------------------------------------------------- */

	/**
	 * Generate, store (hashed), and return a fresh set of backup codes.
	 *
	 * @param int $user_id User ID.
	 * @param int $count   Number of codes.
	 * @return string[] Plaintext codes (shown to the user once).
	 */
	public function generate_backup_codes( $user_id, $count = 10 ) {
		$plain  = array();
		$hashes = array();

		for ( $i = 0; $i < $count; $i++ ) {
			$code     = bin2hex( random_bytes( 5 ) ); // 10 hex chars.
			$plain[]  = $code;
			$hashes[] = password_hash( $code, PASSWORD_DEFAULT );
		}

		update_user_meta( $user_id, self::META_BACKUP, $hashes );

		return $plain;
	}

	/**
	 * Verify and consume a backup code.
	 *
	 * @param int    $user_id User ID.
	 * @param string $code    Submitted code.
	 * @return bool True when a matching code was found and removed.
	 */
	private function consume_backup_code( $user_id, $code ) {
		$code   = strtolower( preg_replace( '/[^A-Za-z0-9]/', '', $code ) );
		$hashes = get_user_meta( $user_id, self::META_BACKUP, true );

		if ( '' === $code || ! is_array( $hashes ) ) {
			return false;
		}

		foreach ( $hashes as $index => $hash ) {
			if ( password_verify( $code, $hash ) ) {
				unset( $hashes[ $index ] );
				update_user_meta( $user_id, self::META_BACKUP, array_values( $hashes ) );
				return true;
			}
		}

		return false;
	}

	/**
	 * Count a user's remaining backup codes.
	 *
	 * @param int $user_id User ID.
	 * @return int
	 */
	public static function backup_codes_remaining( $user_id ) {
		$hashes = get_user_meta( $user_id, self::META_BACKUP, true );

		return is_array( $hashes ) ? count( $hashes ) : 0;
	}

	/**
	 * Remove all two-factor data for a user (disable).
	 *
	 * @param int $user_id User ID.
	 */
	public function disable_for_user( $user_id ) {
		delete_user_meta( $user_id, self::META_ENABLED );
		delete_user_meta( $user_id, self::META_SECRET );
		delete_user_meta( $user_id, self::META_PENDING );
		delete_user_meta( $user_id, self::META_BACKUP );
		delete_user_meta( $user_id, self::META_LAST_TS );
		delete_user_meta( $user_id, self::META_LOGIN_NONCE );
		delete_user_meta( $user_id, self::META_ORIGIN );
		delete_user_meta( $user_id, self::META_TRUSTED );
		// Restart the enrolment grace clock so an admin reset (e.g. a lost
		// device) grants a fresh window instead of an instant lockout.
		delete_user_meta( $user_id, self::META_GRACE_START );
		delete_user_meta( $user_id, self::META_GRACE_RESET_ORIGIN );

		if ( get_current_user_id() === $user_id ) {
			$this->clear_trusted_cookie();
		}
	}

	/* ---------------------------------------------------------------------
	 * Profile enrolment UI
	 * ------------------------------------------------------------------- */

	/**
	 * Enqueue the QR-code renderer on the profile and user-edit screens.
	 *
	 * @param string $hook Current admin page.
	 */
	public function enqueue_profile_assets( $hook ) {
		if ( 'profile.php' !== $hook && 'user-edit.php' !== $hook ) {
			return;
		}

		/**
		 * Filter the QR-code library URL. The library runs entirely in the
		 * browser, so the TOTP secret never leaves the page. Point this at a
		 * locally bundled copy to remove the third-party dependency.
		 *
		 * @param string $url Script URL.
		 */
		$qr_url = apply_filters(
			'gswp_2fa_qr_script_url',
			'https://cdn.jsdelivr.net/npm/qrcode-generator@1.4.4/qrcode.min.js'
		);

		wp_enqueue_script( 'gswp-qrcode', $qr_url, array(), '1.4.4', true );
		wp_add_inline_script( 'gswp-qrcode', $this->get_qr_inline_js() );
	}

	/**
	 * Inline script that renders the otpauth QR code into its container.
	 *
	 * @return string
	 */
	private function get_qr_inline_js() {
		return <<<'JS'
( function() {
	function draw() {
		var el = document.getElementById( 'gswp-2fa-qr' );
		if ( ! el || typeof qrcode === 'undefined' ) {
			return;
		}
		var data = el.getAttribute( 'data-otpauth' );
		if ( ! data ) {
			return;
		}
		try {
			var qr = qrcode( 0, 'M' );
			qr.addData( data );
			qr.make();
			el.innerHTML = qr.createSvgTag( { cellSize: 4, margin: 4, scalable: true } );
		} catch ( e ) {
			el.textContent = '';
		}
	}
	function scrollToSection() {
		// After a setup submit (backup codes shown or a wrong-code error), keep
		// the user on the authenticator section instead of the top of the page.
		if ( ! document.querySelector( '.gswp-2fa-scroll-target' ) ) {
			return;
		}
		var anchor = document.getElementById( 'gswp-2fa' );
		if ( anchor ) {
			anchor.scrollIntoView();
		}
	}
	function init() {
		draw();
		scrollToSection();
	}
	if ( 'loading' === document.readyState ) {
		document.addEventListener( 'DOMContentLoaded', init );
	} else {
		init();
	}
} )();
JS;
	}

	/**
	 * Render the two-factor section on a profile screen.
	 *
	 * @param WP_User $user The user being edited.
	 */
	public function render_profile_section( $user ) {
		if ( ! self::is_feature_enabled() ) {
			return;
		}

		$is_self  = ( get_current_user_id() === $user->ID );
		$enabled  = self::user_has_2fa( $user->ID );

		echo '<h2 id="gswp-2fa">' . esc_html__( 'Two-Factor Authentication (Google Authenticator)', 'google-security-for-wordpress' ) . '</h2>';

		// Surface any one-time notices (new backup codes, setup errors).
		$this->maybe_render_notices( $user->ID );

		wp_nonce_field( 'gswp_2fa_save_' . $user->ID, 'gswp_2fa_nonce' );

		echo '<table class="form-table" role="presentation"><tbody>';

		if ( ! $is_self ) {
			// Administrators can see status and reset another user's 2FA, but
			// never see their secret.
			$this->render_admin_row( $user, $enabled );
		} elseif ( $enabled ) {
			$this->render_manage_rows( $user );
		} else {
			$this->render_setup_rows( $user );
		}

		echo '</tbody></table>';
	}

	/**
	 * Row shown to administrators editing another user.
	 *
	 * @param WP_User $user    Target user.
	 * @param bool    $enabled Whether 2FA is active.
	 */
	private function render_admin_row( $user, $enabled ) {
		?>
		<tr>
			<th scope="row"><?php esc_html_e( 'Status', 'google-security-for-wordpress' ); ?></th>
			<td>
				<?php if ( $enabled ) : ?>
					<p><span class="dashicons dashicons-yes" style="color:#46b450"></span> <?php esc_html_e( 'Two-factor authentication is enabled for this user.', 'google-security-for-wordpress' ); ?></p>
					<?php if ( current_user_can( 'edit_user', $user->ID ) ) : ?>
						<label><input type="checkbox" name="gswp_2fa_admin_disable" value="1" /> <?php esc_html_e( 'Disable two-factor authentication for this user', 'google-security-for-wordpress' ); ?></label>
						<p class="description"><?php esc_html_e( 'Use this to recover access for a user who has lost their authenticator and backup codes.', 'google-security-for-wordpress' ); ?></p>
					<?php endif; ?>
				<?php else : ?>
					<p><?php esc_html_e( 'Two-factor authentication is not enabled for this user.', 'google-security-for-wordpress' ); ?></p>
				<?php endif; ?>
			</td>
		</tr>
		<?php
	}

	/**
	 * Rows shown to a user who already has 2FA enabled.
	 *
	 * @param WP_User $user Current user.
	 */
	private function render_manage_rows( $user ) {
		$remaining = self::backup_codes_remaining( $user->ID );
		?>
		<tr>
			<th scope="row"><?php esc_html_e( 'Status', 'google-security-for-wordpress' ); ?></th>
			<td>
				<p><span class="dashicons dashicons-yes" style="color:#46b450"></span> <?php esc_html_e( 'Two-factor authentication is active on your account.', 'google-security-for-wordpress' ); ?></p>
				<p class="description">
					<?php
					/* translators: %d: number of remaining backup codes. */
					echo esc_html( sprintf( _n( '%d backup code remaining.', '%d backup codes remaining.', $remaining, 'google-security-for-wordpress' ), $remaining ) );
					?>
				</p>
				<?php if ( self::remember_enabled() ) : ?>
					<?php $trusted = self::trusted_device_count( $user->ID ); ?>
					<p class="description" style="margin-top:12px;">
						<?php
						/* translators: %d: number of remembered browsers. */
						echo esc_html( sprintf( _n( '%d browser is currently remembered and can skip the code.', '%d browsers are currently remembered and can skip the code.', $trusted, 'google-security-for-wordpress' ), $trusted ) );
						?>
					</p>
					<?php if ( $trusted > 0 ) : ?>
						<p><label><input type="checkbox" name="gswp_2fa_forget_devices" value="1" /> <?php esc_html_e( 'Forget all remembered browsers (require the code again everywhere)', 'google-security-for-wordpress' ); ?></label></p>
					<?php endif; ?>
				<?php endif; ?>
				<p><label><input type="checkbox" name="gswp_2fa_regen" value="1" /> <?php esc_html_e( 'Generate a new set of backup codes', 'google-security-for-wordpress' ); ?></label></p>
				<p><label><input type="checkbox" name="gswp_2fa_disable" value="1" /> <?php esc_html_e( 'Disable two-factor authentication', 'google-security-for-wordpress' ); ?></label></p>
				<p>
					<label for="gswp_2fa_disable_code"><?php esc_html_e( 'Confirmation code', 'google-security-for-wordpress' ); ?></label>
					<input type="text" name="gswp_2fa_disable_code" id="gswp_2fa_disable_code" class="regular-text" inputmode="numeric" autocomplete="off" />
				</p>
				<p class="description"><?php esc_html_e( 'Enter a current authenticator code or a backup code to disable two-factor authentication.', 'google-security-for-wordpress' ); ?></p>
			</td>
		</tr>
		<?php
	}

	/**
	 * Rows shown to a user setting up 2FA for the first time.
	 *
	 * @param WP_User $user Current user.
	 */
	private function render_setup_rows( $user ) {
		// Persist a pending secret across the render/submit round-trip.
		$secret = self::get_user_secret( $user->ID, self::META_PENDING );
		if ( '' === $secret ) {
			$secret = GSWP_TOTP::generate_secret();
			update_user_meta( $user->ID, self::META_PENDING, self::encrypt_secret( $secret ) );
		} else {
			// Admin-side read: upgrade a legacy plaintext pending secret in place.
			self::maybe_reencrypt_secret( $user->ID, self::META_PENDING, $secret );
		}

		$issuer = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$uri    = GSWP_TOTP::provisioning_uri( $secret, $user->user_login, $issuer );
		?>
		<tr>
			<th scope="row"><?php esc_html_e( 'Set up an authenticator', 'google-security-for-wordpress' ); ?></th>
			<td>
				<p><?php esc_html_e( 'Scan this QR code with Google Authenticator (or any compatible app), then enter the 6-digit code it shows to finish.', 'google-security-for-wordpress' ); ?></p>
				<div id="gswp-2fa-qr" data-otpauth="<?php echo esc_attr( $uri ); ?>" style="width:160px;height:160px;background:#fff;padding:8px;border:1px solid #dcdcde;"></div>
				<p style="margin-top:12px;">
					<?php esc_html_e( "Can't scan it? Enter this setup key manually:", 'google-security-for-wordpress' ); ?><br />
					<code style="font-size:14px;letter-spacing:1px;"><?php echo esc_html( $this->format_secret( $secret ) ); ?></code>
				</p>
			</td>
		</tr>
		<tr>
			<th scope="row"><label for="gswp_2fa_setup_code"><?php esc_html_e( 'Verification code', 'google-security-for-wordpress' ); ?></label></th>
			<td>
				<input type="text" name="gswp_2fa_setup_code" id="gswp_2fa_setup_code" class="regular-text" inputmode="numeric" autocomplete="off" />
				<p class="description"><?php esc_html_e( 'Enter the current 6-digit code and save your profile to enable two-factor authentication.', 'google-security-for-wordpress' ); ?></p>
				<?php submit_button( __( 'Enable two-factor authentication', 'google-security-for-wordpress' ), 'primary', 'gswp_2fa_setup_submit', false ); ?>
			</td>
		</tr>
		<?php
	}

	/**
	 * Group a Base32 secret into readable blocks of four.
	 *
	 * @param string $secret Base32 secret.
	 * @return string
	 */
	private function format_secret( $secret ) {
		return trim( chunk_split( $secret, 4, ' ' ) );
	}

	/**
	 * Render one-time notices (new backup codes or a setup error).
	 *
	 * @param int $user_id User ID.
	 */
	private function maybe_render_notices( $user_id ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( isset( $_GET['gswp_2fa_required'] ) && get_current_user_id() === $user_id ) {
			echo '<div class="notice notice-error inline"><p>' . esc_html__( 'Your account requires two-factor authentication. Set it up below to continue.', 'google-security-for-wordpress' ) . '</p></div>';
		}

		$error = get_transient( 'gswp_2fa_error_' . $user_id );
		if ( $error ) {
			delete_transient( 'gswp_2fa_error_' . $user_id );
			echo '<div class="notice notice-error inline gswp-2fa-scroll-target"><p>' . esc_html( $error ) . '</p></div>';
		}

		$codes = get_transient( 'gswp_2fa_codes_' . $user_id );
		if ( is_array( $codes ) && $codes ) {
			delete_transient( 'gswp_2fa_codes_' . $user_id );
			echo '<div class="notice notice-warning inline gswp-2fa-scroll-target"><p><strong>' . esc_html__( 'Save your backup codes', 'google-security-for-wordpress' ) . '</strong> — ' . esc_html__( 'each can be used once if you lose access to your authenticator. They will not be shown again.', 'google-security-for-wordpress' ) . '</p><p style="font-family:monospace;font-size:14px;line-height:1.8;">';
			echo esc_html( implode( '   ', $codes ) );
			echo '</p></div>';
		}
	}

	/**
	 * Persist profile changes to two-factor settings.
	 *
	 * @param int $user_id User being saved.
	 */
	public function save_profile( $user_id ) {
		if ( ! self::is_feature_enabled() || ! current_user_can( 'edit_user', $user_id ) ) {
			return;
		}

		if ( ! isset( $_POST['gswp_2fa_nonce'] )
			|| ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['gswp_2fa_nonce'] ) ), 'gswp_2fa_save_' . $user_id ) ) {
			return;
		}

		$is_self = ( get_current_user_id() === $user_id );

		// Administrator resetting another user's 2FA.
		if ( ! $is_self ) {
			if ( ! empty( $_POST['gswp_2fa_admin_disable'] ) ) {
				$this->disable_for_user( $user_id );
			}
			return;
		}

		// Disable own 2FA.
		if ( ! empty( $_POST['gswp_2fa_disable'] ) ) {
			// Re-prove possession of the second factor before removing it, so a
			// hijacked session alone cannot disable 2FA on the account.
			$disable_code = isset( $_POST['gswp_2fa_disable_code'] ) ? sanitize_text_field( wp_unslash( $_POST['gswp_2fa_disable_code'] ) ) : '';
			if ( '' === $disable_code || ! $this->verify_user_code( $user_id, $disable_code ) ) {
				set_transient(
					'gswp_2fa_error_' . $user_id,
					__( 'Enter a valid authenticator code or backup code to disable two-factor authentication.', 'google-security-for-wordpress' ),
					MINUTE_IN_SECONDS
				);
				return;
			}
			$this->disable_for_user( $user_id );
			$this->note_account_defender_2fa( 'disabled' );
			return;
		}

		// Forget remembered browsers (require the code again everywhere).
		if ( ! empty( $_POST['gswp_2fa_forget_devices'] ) && self::user_has_2fa( $user_id ) ) {
			delete_user_meta( $user_id, self::META_TRUSTED );
			$this->clear_trusted_cookie();
		}

		// Regenerate backup codes.
		if ( ! empty( $_POST['gswp_2fa_regen'] ) && self::user_has_2fa( $user_id ) ) {
			$codes = $this->generate_backup_codes( $user_id );
			set_transient( 'gswp_2fa_codes_' . $user_id, $codes, 2 * MINUTE_IN_SECONDS );
			return;
		}

		// First-time enrolment: confirm a code against the pending secret.
		if ( ! self::user_has_2fa( $user_id ) && ! empty( $_POST['gswp_2fa_setup_code'] ) ) {
			$pending = self::get_user_secret( $user_id, self::META_PENDING );
			$code    = sanitize_text_field( wp_unslash( $_POST['gswp_2fa_setup_code'] ) );

			$matched = '' !== $pending ? GSWP_TOTP::verify( $pending, $code, 1 ) : false;

			if ( false !== $matched ) {
				update_user_meta( $user_id, self::META_SECRET, self::encrypt_secret( $pending ) );
				update_user_meta( $user_id, self::META_ENABLED, '1' );
				update_user_meta( $user_id, self::META_LAST_TS, $matched );
				update_user_meta( $user_id, self::META_ORIGIN, self::current_site_origin() );
				delete_user_meta( $user_id, self::META_PENDING );
				delete_user_meta( $user_id, self::META_GRACE_START );

				$this->note_account_defender_2fa( 'enabled' );

				$codes = $this->generate_backup_codes( $user_id );
				set_transient( 'gswp_2fa_codes_' . $user_id, $codes, 2 * MINUTE_IN_SECONDS );
			} else {
				set_transient(
					'gswp_2fa_error_' . $user_id,
					__( 'That verification code was incorrect. Scan the code again and retry — make sure your device clock is accurate.', 'google-security-for-wordpress' ),
					MINUTE_IN_SECONDS
				);
			}
		}
	}
}
