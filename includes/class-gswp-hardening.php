<?php
/**
 * Core WordPress Hardening Class
 *
 * Four opt-in hardening switches. Every default preserves the pre-2.33
 * behavior exactly: nothing is blocked, hidden, or removed until an admin
 * (or a network-level constant/filter) turns a switch on.
 *
 * 1. XML-RPC posture      — option gswp_xmlrpc_mode:
 *      ''         (default) no change at all.
 *      'block'    core "disabled" behavior: the xmlrpc_enabled filter returns
 *                 false and the xmlrpc_methods list is emptied, so xmlrpc.php
 *                 answers every call with an XML-RPC fault and no method is
 *                 served. Pingback/brute-force/DDoS amplification through
 *                 xmlrpc.php is dead; the file itself still runs WordPress.
 *      'disabled' everything 'block' does, plus an early abort: on a request
 *                 where XMLRPC_REQUEST is defined (xmlrpc.php defines it
 *                 before loading WordPress), the request is answered with
 *                 HTTP 403 at init priority 1, before any XML-RPC server
 *                 object is constructed. Use this when you do not run any
 *                 XML-RPC consumer (Jetpack, mobile apps, external pingbacks).
 * 2. User-enumeration     — option gswp_block_user_enumeration ('1'/'0').
 *    closure              /wp-json/wp/v2/users and /wp-json/wp/v2/users/{id}
 *                         return 403 for every user WITHOUT the list_users
 *                         capability (logged-out visitors AND logged-in
 *                         subscribers — the single user route leaks the same
 *                         data as the collection), and ?author=N /
 *                         ?author_name=slug render the 404 template for
 *                         logged-out visitors only. Users with list_users
 *                         are never affected. Front-end integrations that
 *                         resolve author display names through the users
 *                         route with a logged-in subscriber must whitelist
 *                         (filter) or leave this off.
 * 3. Header hygiene       — option gswp_header_hygiene ('1'/'0'). On the
 *    (front end)          front end only, removes the generator tag, the
 *                         RSD and wlwmanifest links, the shortlink tag and
 *                         Link header, and the X-Pingback response header.
 * 4. File-editor lock     — option gswp_lock_file_editor ('1'/'0'). When on,
 *                         defines DISALLOW_FILE_EDIT at plugins_loaded,
 *                         before any admin screen renders. A value already
 *                         defined (wp-config.php, another mu-plugin) is
 *                         respected as-is: this switch never redefines or
 *                         overrides an existing constant.
 *
 * Precedence (one line each, see the resolvers below):
 *   constant  >  option.  The gswp_hardening_* filters receive the resolved
 *   value last and have the final say.
 *
 * MainWP and network admins can enforce a posture site-wide by defining in
 * wp-config.php / a mu-plugin:
 *   GSWP_XMLRPC_MODE              ('' | 'block' | 'disabled')
 *   GSWP_BLOCK_USER_ENUMERATION   (boolean-ish: '1', true, '0', false)
 *   GSWP_HEADER_HYGIENE           (boolean-ish)
 *   GSWP_LOCK_FILE_EDITOR         (boolean-ish)
 *
 * @package Google_Security_For_WordPress
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class GSWP_Hardening {

	/** Option holding the XML-RPC posture. */
	const OPT_XMLRPC = 'gswp_xmlrpc_mode';

	/** Option toggling user-enumeration closure. */
	const OPT_ENUMERATION = 'gswp_block_user_enumeration';

	/** Option toggling front-end header hygiene. */
	const OPT_HEADERS = 'gswp_header_hygiene';

	/** Option toggling the DISALLOW_FILE_EDIT lock. */
	const OPT_FILE_EDITOR = 'gswp_lock_file_editor';

	/** Accepted xmlrpc_mode values. Anything else resolves to '' (no change). */
	const MODES = array( '', 'block', 'disabled' );

	/**
	 * Constructor.
	 *
	 * Hooks register only for the switches that are actually on, so the
	 * default (all-off) state adds no filters beyond these cheap reads. The
	 * settings-form handler registers unconditionally: it is a single named
	 * admin-post action and it re-validates everything at save time.
	 */
	public function __construct() {
		$mode = self::xmlrpc_mode();

		if ( 'block' === $mode || 'disabled' === $mode ) {
			add_filter( 'xmlrpc_enabled', '__return_false' );
			add_filter( 'xmlrpc_methods', '__return_empty_array' );
		}

		if ( 'disabled' === $mode ) {
			add_action( 'init', array( $this, 'abort_xmlrpc_request' ), 1 );
		}

		if ( self::blocks_user_enumeration() ) {
			add_filter( 'rest_pre_dispatch', array( $this, 'guard_user_routes' ), 10, 3 );
			add_action( 'template_redirect', array( $this, 'guard_author_queries' ), 1 );
		}

		if ( self::does_header_hygiene() ) {
			add_action( 'init', array( $this, 'register_header_hygiene' ), 1 );
		}

		if ( self::locks_file_editor() && ! defined( 'DISALLOW_FILE_EDIT' ) ) {
			define( 'DISALLOW_FILE_EDIT', true );
		}

		add_action( 'admin_post_gswp_hardening_save', array( $this, 'handle_save' ) );
	}

	/* -----------------------------------------------------------------
	 * Resolvers: constant > option, filter wins last.
	 * --------------------------------------------------------------- */

	/**
	 * Effective XML-RPC posture: GSWP_XMLRPC_MODE overrides the option, and
	 * the gswp_hardening_xmlrpc_mode filter has the final say. Unknown
	 * values resolve to '' (unchanged behavior).
	 *
	 * @return string '' | 'block' | 'disabled'
	 */
	public static function xmlrpc_mode() {
		$mode = defined( 'GSWP_XMLRPC_MODE' )
			? (string) GSWP_XMLRPC_MODE
			: (string) get_option( self::OPT_XMLRPC, '' );

		if ( ! in_array( $mode, self::MODES, true ) ) {
			$mode = '';
		}

		$mode = (string) apply_filters( 'gswp_hardening_xmlrpc_mode', $mode );

		return in_array( $mode, self::MODES, true ) ? $mode : '';
	}

	/**
	 * Shared boolean resolver: constant overrides option ('0'/false turn it
	 * off, anything truthy turns it on), then the filter has the final say.
	 *
	 * @param string $constant Constant name, e.g. GSWP_HEADER_HYGIENE.
	 * @param string $option   Option name.
	 * @param string $filter   Filter name applied last.
	 * @return bool
	 */
	private static function resolve_toggle( $constant, $option, $filter ) {
		$on = defined( $constant )
			? filter_var( constant( $constant ), FILTER_VALIDATE_BOOLEAN )
			: '1' === (string) get_option( $option, '0' );

		return (bool) apply_filters( $filter, $on );
	}

	/**
	 * Whether the user-enumeration closure is active.
	 *
	 * @return bool
	 */
	public static function blocks_user_enumeration() {
		return self::resolve_toggle(
			'GSWP_BLOCK_USER_ENUMERATION',
			self::OPT_ENUMERATION,
			'gswp_hardening_block_user_enumeration'
		);
	}

	/**
	 * Whether front-end header hygiene is active.
	 *
	 * @return bool
	 */
	public static function does_header_hygiene() {
		return self::resolve_toggle(
			'GSWP_HEADER_HYGIENE',
			self::OPT_HEADERS,
			'gswp_hardening_header_hygiene'
		);
	}

	/**
	 * Whether the file editor should be locked.
	 *
	 * @return bool
	 */
	public static function locks_file_editor() {
		return self::resolve_toggle(
			'GSWP_LOCK_FILE_EDITOR',
			self::OPT_FILE_EDITOR,
			'gswp_hardening_lock_file_editor'
		);
	}

	/**
	 * Canonicalize an xmlrpc_mode value. Anything not whitelisted becomes ''
	 * so a bad save (or a bad constant) can never mean "block everything".
	 *
	 * @param mixed $mode Raw value.
	 * @return string
	 */
	public static function sanitize_mode( $mode ) {
		$mode = is_scalar( $mode ) ? (string) $mode : '';

		return in_array( $mode, self::MODES, true ) ? $mode : '';
	}

	/* -----------------------------------------------------------------
	 * 1. XML-RPC posture.
	 * --------------------------------------------------------------- */

	/**
	 * 'disabled' mode: kill actual xmlrpc.php requests with 403 before the
	 * XML-RPC server does any work. XMLRPC_REQUEST is defined by the
	 * xmlrpc.php front controller before WordPress loads, so this fires on
	 * every XML-RPC request and only there.
	 */
	public function abort_xmlrpc_request() {
		if ( ! defined( 'XMLRPC_REQUEST' ) || ! XMLRPC_REQUEST ) {
			return;
		}

		status_header( 403 );
		nocache_headers();
		wp_die( esc_html__( 'XML-RPC is disabled on this site.', 'google-security-for-wordpress' ), 403 );
	}

	/* -----------------------------------------------------------------
	 * 2. User-enumeration closure.
	 * --------------------------------------------------------------- */

	/**
	 * 403 the /wp/v2/users collection and single-user routes for visitors
	 * who cannot list users. The routes only ever expose public author
	 * profiles, so legitimate content readers are unaffected; authors
	 * continue to read and edit their own posts through the posts routes.
	 *
	 * @param null|WP_Error   $result  Short-circuit value (null to proceed).
	 * @param WP_REST_Server  $server  Server instance.
	 * @param WP_REST_Request $request Request being dispatched.
	 * @return null|WP_Error
	 */
	public function guard_user_routes( $result, $server, $request ) {
		if ( null !== $result ) {
			return $result;
		}

		if ( ! preg_match( '#^/wp/v2/users(/\d+)?$#i', $request->get_route() ) ) {
			return $result;
		}

		if ( is_user_logged_in() && current_user_can( 'list_users' ) ) {
			return $result;
		}

		/**
		 * Per-request exemption for the users-route guard (front-end code
		 * that legitimately resolves display names for subscribers).
		 *
		 * @param bool              $allow   False = refuse (default while the feature is on).
		 * @param WP_REST_Request   $request The incoming users-route request.
		 */
		if ( apply_filters( 'gswp_hardening_allow_user_route', false, $request ) ) {
			return $result;
		}

		return new WP_Error(
			'gswp_forbidden',
			__( 'This endpoint is disabled on this site.', 'google-security-for-wordpress' ),
			array( 'status' => 403 )
		);
	}

	/**
	 * Render the 404 template instead of an author archive for logged-out
	 * visitors probing ?author=N or ?author_name=slug. The query is flipped
	 * to a 404 (not a redirect) so the standard 404 template renders and no
	 * existence signal leaks through status codes.
	 */
	public function guard_author_queries() {
		if ( is_admin() || is_user_logged_in() ) {
			return;
		}

		global $wp_query;

		if ( ! $wp_query instanceof WP_Query || ! $wp_query->is_main_query() ) {
			return;
		}

		if ( ! get_query_var( 'author' ) && ! get_query_var( 'author_name' ) ) {
			return;
		}

		$wp_query->set_404();
		status_header( 404 );
		nocache_headers();
	}

	/* -----------------------------------------------------------------
	 * 3. Front-end header hygiene.
	 * --------------------------------------------------------------- */

	/**
	 * Strip the generator tag, RSD, wlwmanifest and shortlink output and the
	 * X-Pingback response header. Front end only; every hook here fires at
	 * wp_head / send_headers, well after construction on plugins_loaded.
	 * The the_generator filter also covers feed generator tags.
	 */
	public function register_header_hygiene() {
		if ( is_admin() ) {
			return;
		}

		remove_action( 'wp_head', 'wp_generator' );
		remove_action( 'wp_head', 'rsd_link' );
		remove_action( 'wp_head', 'wlwmanifest_link' );
		remove_action( 'wp_head', 'wp_shortlink_wp_head' );
		remove_action( 'wp_head', 'wp_shortlink_header' );

		add_filter( 'the_generator', '__return_empty_string' );
		add_filter( 'wp_headers', array( $this, 'remove_pingback_header' ), 20 );
	}

	/**
	 * Drop the X-Pingback header core adds via hook_header_info() at
	 * wp_headers priority 10.
	 *
	 * @param array $headers Response headers.
	 * @return array
	 */
	public function remove_pingback_header( $headers ) {
		if ( is_array( $headers ) && isset( $headers['X-Pingback'] ) ) {
			unset( $headers['X-Pingback'] );
		}

		return $headers;
	}

	/* -----------------------------------------------------------------
	 * Settings form (plain PHP card rendered below the React root).
	 * --------------------------------------------------------------- */

	/**
	 * Handle the settings form POST from admin-post.php. Nonce + capability
	 * first, then the same strict validation the REST route applies, then
	 * redirect back to the settings page. Options are written before the
	 * redirect; when the redirect is short-circuited (filtered to false)
	 * the request continues instead of exiting.
	 */
	public function handle_save() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to change hardening settings.', 'google-security-for-wordpress' ), 403 );
		}

		check_admin_referer( 'gswp_hardening_save', 'gswp_hardening_nonce' );

		$raw  = isset( $_POST['xmlrpc_mode'] ) ? wp_unslash( $_POST['xmlrpc_mode'] ) : '';
		$mode = self::sanitize_mode( $raw );

		update_option( self::OPT_XMLRPC, $mode );
		update_option( self::OPT_ENUMERATION, empty( $_POST['block_user_enumeration'] ) ? '0' : '1' );
		update_option( self::OPT_HEADERS, empty( $_POST['header_hygiene'] ) ? '0' : '1' );
		update_option( self::OPT_FILE_EDITOR, empty( $_POST['lock_file_editor'] ) ? '0' : '1' );

		$url = add_query_arg(
			array(
				'page'            => 'gswp-admin',
				'gswp_hardening'  => 'saved',
			),
			admin_url( 'options-general.php' )
		);

		if ( wp_safe_redirect( $url ) ) {
			exit;
		}
	}

	/**
	 * Render the "Core Hardening" card. Plain PHP on purpose: the React
	 * bundle is not rebuilt here, so the form posts to admin-post.php and
	 * this class answers it (handle_save). All output is escaped.
	 */
	public static function render_settings_card() {
		$mode      = self::xmlrpc_mode();
		$enum_on   = self::blocks_user_enumeration();
		$headers   = self::does_header_hygiene();
		$editor    = self::locks_file_editor();
		$saved     = isset( $_GET['gswp_hardening'] ) && 'saved' === $_GET['gswp_hardening'];

		$locked = array(
			'xmlrpc'   => defined( 'GSWP_XMLRPC_MODE' ),
			'enum'     => defined( 'GSWP_BLOCK_USER_ENUMERATION' ),
			'headers'  => defined( 'GSWP_HEADER_HYGIENE' ),
			'editor'   => defined( 'GSWP_LOCK_FILE_EDITOR' ) || defined( 'DISALLOW_FILE_EDIT' ),
		);
		?>
		<div class="gswp-hardening-card" style="max-width:800px;margin-top:24px;border:1px solid #c3c4c7;background:#fff;padding:16px 20px;">
			<h2 style="margin-top:0;"><?php esc_html_e( 'Core Hardening', 'google-security-for-wordpress' ); ?></h2>
			<?php if ( $saved ) : ?>
				<div class="notice notice-success inline" style="margin:0 0 12px;"><p><?php esc_html_e( 'Hardening settings saved.', 'google-security-for-wordpress' ); ?></p></div>
			<?php endif; ?>
			<p class="description"><?php esc_html_e( 'All switches are off by default and only take effect once saved here, forced by a constant, or filtered. Changes apply on the next request.', 'google-security-for-wordpress' ); ?></p>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="gswp_hardening_save">
				<?php wp_nonce_field( 'gswp_hardening_save', 'gswp_hardening_nonce' ); ?>

				<h3><?php esc_html_e( 'XML-RPC', 'google-security-for-wordpress' ); ?></h3>
				<label style="display:block;margin:6px 0;">
					<input type="radio" name="xmlrpc_mode" value="" <?php checked( '', $mode ); ?>>
					<strong><?php esc_html_e( 'Off (default)', 'google-security-for-wordpress' ); ?></strong> — <?php esc_html_e( 'XML-RPC works exactly as WordPress ships it.', 'google-security-for-wordpress' ); ?>
				</label>
				<label style="display:block;margin:6px 0;">
					<input type="radio" name="xmlrpc_mode" value="block" <?php checked( 'block', $mode ); ?>>
					<strong><?php esc_html_e( 'Block methods', 'google-security-for-wordpress' ); ?></strong> — <?php esc_html_e( 'xmlrpc.php stays reachable but every method is refused with an XML-RPC fault (core disabled-services behavior).', 'google-security-for-wordpress' ); ?>
				</label>
				<label style="display:block;margin:6px 0;">
					<input type="radio" name="xmlrpc_mode" value="disabled" <?php checked( 'disabled', $mode ); ?>>
					<strong><?php esc_html_e( 'Disable completely', 'google-security-for-wordpress' ); ?></strong> — <?php esc_html_e( 'XML-RPC requests are answered with HTTP 403 before WordPress processes them.', 'google-security-for-wordpress' ); ?>
				</label>
				<p class="description" style="color:#b32d2e;"><?php esc_html_e( 'Warning: blocking or disabling XML-RPC breaks Jetpack connections, the WordPress mobile apps, pingbacks and trackbacks, and any XML-RPC integration. Pingbacks were disabled in WordPress 6.8 and are slated for removal.', 'google-security-for-wordpress' ); ?></p>
				<?php if ( $locked['xmlrpc'] ) : ?>
					<p class="description"><?php esc_html_e( 'Overridden: the GSWP_XMLRPC_MODE constant is set and wins over this form.', 'google-security-for-wordpress' ); ?></p>
				<?php endif; ?>

				<h3><?php esc_html_e( 'User enumeration', 'google-security-for-wordpress' ); ?></h3>
				<label style="display:block;margin:6px 0;">
					<input type="checkbox" name="block_user_enumeration" value="1" <?php checked( $enum_on ); ?>>
					<strong><?php esc_html_e( 'Block author/username enumeration', 'google-security-for-wordpress' ); ?></strong> — <?php esc_html_e( 'Anyone without the list_users capability (logged-out visitors and logged-in subscribers) gets 403 on /wp-json/wp/v2/users (collection and single); logged-out visitors get a 404 page for ?author= archives. Users with list_users are never affected.', 'google-security-for-wordpress' ); ?>
				</label>
				<p class="description" style="color:#b32d2e;"><?php esc_html_e( 'Warning: also returns 404 for front-end author archives (example.com/author/name) to logged-out visitors, and refuses subscriber-authenticated front-end code that looks users up via /wp/v2/users. Turn this off if you publish author pages on purpose or rely on such lookups.', 'google-security-for-wordpress' ); ?></p>
				<?php if ( $locked['enum'] ) : ?>
					<p class="description"><?php esc_html_e( 'Overridden: the GSWP_BLOCK_USER_ENUMERATION constant is set and wins over this form.', 'google-security-for-wordpress' ); ?></p>
				<?php endif; ?>

				<h3><?php esc_html_e( 'Header hygiene (front end only)', 'google-security-for-wordpress' ); ?></h3>
				<label style="display:block;margin:6px 0;">
					<input type="checkbox" name="header_hygiene" value="1" <?php checked( $headers ); ?>>
					<strong><?php esc_html_e( 'Remove generator, RSD, wlwmanifest, shortlink and X-Pingback output', 'google-security-for-wordpress' ); ?></strong> — <?php esc_html_e( 'Strips the WordPress version generator tag (including feeds), the RSD and wlwmanifest links, the shortlink tag and header, and the X-Pingback response header. Admin screens are untouched.', 'google-security-for-wordpress' ); ?>
				</label>
				<?php if ( $locked['headers'] ) : ?>
					<p class="description"><?php esc_html_e( 'Overridden: the GSWP_HEADER_HYGIENE constant is set and wins over this form.', 'google-security-for-wordpress' ); ?></p>
				<?php endif; ?>

				<h3><?php esc_html_e( 'File editor lock', 'google-security-for-wordpress' ); ?></h3>
				<label style="display:block;margin:6px 0;">
					<input type="checkbox" name="lock_file_editor" value="1" <?php checked( $editor ); ?>>
					<strong><?php esc_html_e( 'Lock the theme/plugin file editor (DISALLOW_FILE_EDIT)', 'google-security-for-wordpress' ); ?></strong> — <?php esc_html_e( 'Defines DISALLOW_FILE_EDIT so a compromised admin account cannot inject PHP through the built-in editors. A value already set in wp-config.php is always respected.', 'google-security-for-wordpress' ); ?>
				</label>
				<p class="description" style="color:#b32d2e;"><?php esc_html_e( 'Warning: removes Appearance → Theme File Editor and Plugins → Plugin File Editor. Code and file changes then require SFTP, SSH or a file-manager plugin.', 'google-security-for-wordpress' ); ?></p>
				<?php if ( $locked['editor'] ) : ?>
					<p class="description"><?php esc_html_e( 'Controlled by an existing DISALLOW_FILE_EDIT constant (wp-config.php or another plugin), or by GSWP_LOCK_FILE_EDITOR: whichever value that constant defines is what applies, regardless of this form.', 'google-security-for-wordpress' ); ?></p>
				<?php endif; ?>

				<p style="margin:16px 0 0;"><button type="submit" class="button button-primary"><?php esc_html_e( 'Save hardening settings', 'google-security-for-wordpress' ); ?></button></p>
			</form>
			<p class="description"><?php esc_html_e( 'Networks and MainWP admins can enforce these values with the GSWP_XMLRPC_MODE, GSWP_BLOCK_USER_ENUMERATION, GSWP_HEADER_HYGIENE and GSWP_LOCK_FILE_EDITOR constants, or the matching gswp_hardening_* filters. Constants win over this page.', 'google-security-for-wordpress' ); ?></p>
		</div>
		<?php
	}
}
