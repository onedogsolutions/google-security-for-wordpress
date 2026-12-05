<?php
/**
 * Frontend Class
 *
 * Handles public enqueuing of the Google reCAPTCHA scripts and form hidden inputs.
 *
 * @package Google_Security_For_WordPress
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class GSWP_Frontend {

	/**
	 * Constructor.
	 */
	public function __construct() {
		// Priority 20: run after other plugins have enqueued their scripts, so
		// the loader sees the full picture when deduplicating at render time.
		add_action( 'wp_enqueue_scripts', array( $this, 'register_scripts' ), 20 );

		// Check if forms are enabled and hook accordingly.
		if ( '1' === get_option( 'gswp_enable_login', '0' ) ) {
			add_action( 'woocommerce_login_form_end', array( $this, 'inject_login_field' ) );
		}

		if ( '1' === get_option( 'gswp_enable_registration', '0' ) ) {
			add_action( 'woocommerce_register_form_end', array( $this, 'inject_registration_field' ) );
		}

		if ( '1' === get_option( 'gswp_enable_checkout', '0' ) ) {
			add_action( 'woocommerce_review_order_before_submit', array( $this, 'inject_checkout_field' ) );
		}
	}

	/**
	 * Register the Google reCAPTCHA v3 script.
	 *
	 * Registration is owned by GSWP_Recaptcha_Loader, which also decides at
	 * render time whether our tag is emitted or deduplicated against another
	 * plugin's loader for the same site key.
	 *
	 * LOADER SCOPE — H4 root-cause note, 2026-12-05: this is the plugin's
	 * only site-wide hook on wp_enqueue_scripts and it deliberately
	 * REGISTERS ONLY; nothing in this class enqueues. Enqueues are made
	 * exclusively by code paths that print a token field or protect the
	 * screen on the current page — inject_recaptcha_field() above for the
	 * WooCommerce login/registration/checkout forms, the GF/FF/CF7/WS Form
	 * providers, GSWP_Comments, GSWP_Xootix, GSWP_Account_Defender, and the
	 * PowerPack/Beaver Builder/Login-Signup Popup bridges via
	 * GSWP_Assets::enqueue_api_script(), the Blocks checkout integration
	 * (registered script handle), and GSWP_Login::print_scripts() on
	 * wp-login.php. A page without a protected form — a plain homepage —
	 * therefore loads no loader tag: this is by design (load only where a
	 * token can be needed), not an enqueue regression. No option or filter
	 * exists to opt into unconditional site-wide loading (greps for
	 * gswp_load_loader / gswp_site_wide match nothing in code or options);
	 * if cross-page Enterprise telemetry is ever wanted on form-free pages,
	 * the future opt-in — a filter consulted here that upgrades
	 * ensure_registered() to GSWP_Recaptcha_Loader::enqueue() — belongs at
	 * this gate, where the dedup in filter_tag still keeps one loader per
	 * key per page.
	 */
	public function register_scripts() {
		GSWP_Recaptcha_Loader::ensure_registered();
	}

	/**
	 * Inject the hidden field for the login form.
	 */
	public function inject_login_field() {
		$this->inject_recaptcha_field( 'login' );
	}

	/**
	 * Inject the hidden field for the registration form.
	 */
	public function inject_registration_field() {
		$this->inject_recaptcha_field( 'register' );
	}

	/**
	 * Inject the hidden field for the checkout form.
	 */
	public function inject_checkout_field() {
		$this->inject_recaptcha_field( 'checkout' );
	}

	/**
	 * Inject hidden reCAPTCHA response fields into the form.
	 *
	 * @param string $action The reCAPTCHA action name for this form.
	 */
	public function inject_recaptcha_field( $action ) {
		// Single gate shared with server-side enforcement: never print a token
		// field this plugin cannot populate.
		if ( ! GSWP_Recaptcha_Loader::will_load() ) {
			return;
		}

		// Ensure the API script is loaded and the shared bootstrap is queued.
		// The bootstrap prints once from the footer, so it is never duplicated
		// when WooCommerce re-renders this field inside AJAX checkout fragments.
		GSWP_Recaptcha_Loader::enqueue();

		// Print the hidden input field.
		printf(
			'<input type="hidden" name="g-recaptcha-response" class="g-recaptcha-response" data-recaptcha-action="%s" value="" />',
			esc_attr( $action )
		);
	}
}
