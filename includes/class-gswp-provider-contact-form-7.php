<?php
/**
 * Contact Form 7 Provider
 *
 * Makes this plugin the reCAPTCHA implementation for Contact Form 7, to the
 * same specification as GSWP_Provider_Gravity_Forms and
 * GSWP_Provider_Fluent_Forms.
 *
 * Like the other providers it NEVER switches Contact Form 7's own reCAPTCHA
 * off and never writes to a Contact Form 7 option. Detection drives the
 * coverage report and the operator notice (GSWP_Foreign_Recaptcha); retiring
 * the host plugin's captcha is the operator's action. The reCAPTCHA Conflict
 * Guard already suppresses a divergent-key CF7 loader generically by its
 * source URL in 'site' mode, so nothing here removes a host hook.
 *
 * ---------------------------------------------------------------------------
 * VERIFICATION STATUS
 *
 * Every binding in this file has been read directly from installed source:
 * Contact Form 7 6.2.6 (modules/recaptcha, modules/stripe, includes/submission.php,
 * includes/contact-form.php, includes/rest-api.php). Nothing here should be
 * treated as verified for a different major version.
 *
 * Three Contact Form 7 specifics carry more weight than any hook name:
 *
 *   1. SUBMISSION TRANSPORT. CF7 submits over fetch to its REST feedback
 *      endpoint (contact-forms/{id}/feedback) with a multipart/form-data body
 *      built from `new FormData(form)`. PHP populates $_POST from that body,
 *      which is exactly what WPCF7_Submission::setup_posted_data() reads. Our
 *      token field is underscore-prefixed (_gswp_recaptcha_token) so
 *      setup_posted_data() STRIPS it from the posted data it keeps — it never
 *      pollutes a mail tag — but it is still present in $_POST, so the token
 *      is read from $_POST directly, never from get_posted_data().
 *
 *   2. TWO ENFORCEMENT CHANNELS. A non-payment form is judged in the
 *      `wpcf7_spam` filter (priority 8, before CF7's own reCAPTCHA at 9):
 *      returning true files the submission as spam through CF7's native
 *      mechanism (add_spam_log). CF7 has no "admit silently and file as spam"
 *      channel — the visitor sees the spam message — which is a genuine CF7
 *      limitation against Gravity Forms' silent Spam folder. A Stripe payment
 *      form is judged in `wpcf7_before_send_mail` (priority 5, before Stripe
 *      creates the PaymentIntent at 10): refusing sets $abort and a NEUTRAL
 *      response, so the status becomes 'aborted', never 'spam'. A payment is
 *      never told it looks like spam.
 *
 *   3. STRIPE CHARGE TIMING. Pass 1 creates a PaymentIntent in state
 *      requires_payment_method — NO charge. The browser then captures the card
 *      client-side (stripe.confirmCardPayment) and re-submits as Pass 2 with
 *      _wpcf7_stripe_payment_intent set. The charge happens BETWEEN the passes,
 *      so Pass 1 is the only enforcement point. Pass 2 must ADMIT a captured
 *      payment: CF7's own wpcf7_stripe_skip_spam_check has already verified the
 *      PI succeeded and its parameters hash matches. Refusing Pass 2 would
 *      strand a captured payment. The Pass 1 verdict is carried to Pass 2 by a
 *      transient bound to the PaymentIntent id, not by the token (the bootstrap
 *      re-mints a fresh token between passes).
 * ---------------------------------------------------------------------------
 *
 * @package Google_Security_For_WordPress
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class GSWP_Provider_Contact_Form_7 implements GSWP_Form_Provider {

	/**
	 * Name of the hidden token field injected into CF7 forms.
	 *
	 * Underscore-prefixed so WPCF7_Submission::setup_posted_data() strips it
	 * from the posted data it retains (it never reaches a mail tag). The token
	 * is read from $_POST, which the multipart REST body populates. The class
	 * attribute is what matters — the shared footer bootstrap fills every
	 * .g-recaptcha-response on the page.
	 */
	const TOKEN_FIELD = '_gswp_recaptcha_token';

	/**
	 * Companion field holding the token the last submit spent.
	 *
	 * A back-reference and nothing more: it lets a re-post after a FAILED
	 * Pass 1 replay that refusal even when the bootstrap has already put a
	 * fresh token in TOKEN_FIELD. It can only ever replay a failure, never
	 * admit anything. See replay_failed_verdict().
	 */
	const SPENT_FIELD = '_gswp_cf7_spent';

	/**
	 * Transient prefix for a FAILED Pass 1 verdict, keyed by token hash.
	 */
	const PRECHECK_PREFIX = 'gswp_cf7_pv_';

	/**
	 * Transient prefix binding a Pass 1 verdict to a Stripe PaymentIntent id.
	 */
	const PI_PREFIX = 'gswp_cf7_pi_';

	/**
	 * How long a failed Pass 1 verdict stays replayable.
	 */
	const PRECHECK_TTL = 15 * MINUTE_IN_SECONDS;

	/**
	 * How long a Pass 1 → Pass 2 PaymentIntent binding stays redeemable. Covers
	 * a 3-D Secure challenge between creating the PI and confirming the card.
	 */
	const PI_TTL = 30 * MINUTE_IN_SECONDS;

	/**
	 * Option recording, per form, when a token field was last injected.
	 */
	const INJECTION_OPTION = 'gswp_cf7_injection_log';

	/**
	 * Option recording, per form, why the last submission was rejected.
	 */
	const REJECTION_OPTION = 'gswp_cf7_last_rejection';

	/**
	 * Option listing form ids that are never submitted by a visitor.
	 *
	 * An operator declaration, never inferred from the request. It suppresses
	 * exactly one thing — the missing-token alarm — and nothing else. A
	 * submission carrying a token is scored whatever this says. See the
	 * Gravity Forms provider's INTERNAL_OPTION for the full rationale.
	 */
	const INTERNAL_OPTION = 'gswp_cf7_internal_forms';

	/**
	 * Per-request cache of derived form data and classification.
	 *
	 * @var array<string,array<int,mixed>>
	 */
	private $memo = array();

	/**
	 * Shared verifier.
	 *
	 * @var GSWP_Verifier|null
	 */
	private $verifier = null;

	/**
	 * Assessment name captured during Pass 1, awaiting the PaymentIntent to
	 * bind it to, and restored on Pass 2 for annotation. Keyed by form id.
	 *
	 * @var array<int,string>
	 */
	private $pending_assessment = array();

	/**
	 * Forms whose Pass 1 was admitted this request, awaiting the
	 * wpcf7_submission_result filter to bind the verdict to the new PI.
	 *
	 * @var array<int,bool>
	 */
	private $pending_pass1 = array();

	/**
	 * Forms whose payment capture has already been annotated this request.
	 *
	 * @var array<int,bool>
	 */
	private $annotated = array();

	/**
	 * {@inheritDoc}
	 */
	public function id() {
		return 'contact-form-7';
	}

	/**
	 * {@inheritDoc}
	 */
	public function label() {
		return 'Contact Form 7';
	}

	/**
	 * {@inheritDoc}
	 */
	public function is_active() {
		return defined( 'WPCF7_VERSION' ) && class_exists( 'WPCF7_ContactForm' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function forms() {
		if ( ! $this->is_active() || ! method_exists( 'WPCF7_ContactForm', 'find' ) ) {
			return array();
		}

		$forms = WPCF7_ContactForm::find(
			array(
				'posts_per_page' => -1,
				'post_status'    => 'publish',
			)
		);

		if ( ! is_array( $forms ) ) {
			return array();
		}

		$out = array();
		foreach ( $forms as $form ) {
			if ( ! is_object( $form ) || ! method_exists( $form, 'id' ) ) {
				continue;
			}
			$out[ (int) $form->id() ] = (string) $form->title();
		}

		return $out;
	}

	/**
	 * A contact form object by id, memoized.
	 *
	 * @param int|string $form_id Form id.
	 * @return WPCF7_ContactForm|null
	 */
	private function form( $form_id ) {
		$form_id = (int) $form_id;
		if ( isset( $this->memo['form'][ $form_id ] ) ) {
			return $this->memo['form'][ $form_id ];
		}

		$form = null;
		if ( $form_id && method_exists( 'WPCF7_ContactForm', 'get_instance' ) ) {
			$instance = WPCF7_ContactForm::get_instance( $form_id );
			if ( is_object( $instance ) ) {
				$form = $instance;
			}
		}

		$this->memo['form'][ $form_id ] = $form;

		return $form;
	}

	/**
	 * {@inheritDoc}
	 *
	 * A form is ineligible when it runs a challenge we have no score-only
	 * equivalent for (a visible v2 checkbox, or a third-party hCaptcha /
	 * Turnstile reported as 'other'), or when its captcha state cannot be
	 * determined. CF7's own reCAPTCHA is v3 score-only, so a form running it
	 * IS eligible — replacing it is the whole point, and the operator retires
	 * CF7's keys via the foreign-reCAPTCHA notice.
	 */
	public function form_is_eligible( $form_id ) {
		if ( null === $this->form( $form_id ) ) {
			return false;
		}

		return ! in_array( $this->native_captcha_state( $form_id ), array( 'v2', 'other', 'unknown' ), true );
	}

	/**
	 * Whether a form is driven programmatically rather than by a visitor.
	 *
	 * @param int|string $form_id Form id.
	 * @return bool
	 */
	public function form_is_internal( $form_id ) {
		$listed = get_option( self::INTERNAL_OPTION, array() );
		$listed = is_array( $listed ) ? array_map( 'intval', $listed ) : array();

		$internal = in_array( (int) $form_id, $listed, true );

		/**
		 * Filter whether a Contact Form 7 form is internal (never publicly
		 * submitted).
		 *
		 * @param bool $internal Whether the form is internal.
		 * @param int  $form_id  Form identifier.
		 */
		return (bool) apply_filters( 'gswp_cf7_form_is_internal', $internal, (int) $form_id );
	}

	/**
	 * {@inheritDoc}
	 *
	 * A form takes payment when CF7's built-in Stripe service is active AND
	 * the stored form template carries a [stripe] form-tag. Derived from the
	 * form definition, never the request.
	 */
	public function form_has_payment( $form_id ) {
		$cached = $this->memo_get( 'payment', $form_id );
		if ( null !== $cached ) {
			return $cached;
		}

		return $this->memo_set( 'payment', $form_id, $this->compute_has_payment( $form_id ) );
	}

	/**
	 * Uncached body of form_has_payment().
	 *
	 * @param int|string $form_id Form id.
	 * @return bool
	 */
	private function compute_has_payment( $form_id ) {
		$form = $this->form( $form_id );
		if ( null === $form ) {
			// Cannot inspect it: fail closed, per this class's standing rule.
			return true;
		}

		if ( ! $this->stripe_active() ) {
			return false;
		}

		return null !== $this->stripe_tag( $form_id );
	}

	/**
	 * Whether CF7's built-in Stripe service is configured and active.
	 *
	 * @return bool
	 */
	private function stripe_active() {
		if ( ! class_exists( 'WPCF7_Stripe' ) || ! method_exists( 'WPCF7_Stripe', 'get_instance' ) ) {
			return false;
		}

		$service = WPCF7_Stripe::get_instance();

		return is_object( $service ) && method_exists( $service, 'is_active' ) && $service->is_active();
	}

	/**
	 * The first [stripe] form-tag on a form, or null.
	 *
	 * @param int|string $form_id Form id.
	 * @return WPCF7_FormTag|null
	 */
	private function stripe_tag( $form_id ) {
		$form = $this->form( $form_id );
		if ( null === $form || ! method_exists( $form, 'scan_form_tags' ) ) {
			return null;
		}

		$tags = $form->scan_form_tags( array( 'type' => 'stripe' ) );

		return ! empty( $tags[0] ) ? $tags[0] : null;
	}

	/**
	 * {@inheritDoc}
	 *
	 * Core Contact Form 7 creates no WordPress account and changes no
	 * password, so the only fail-closed surface is payment. A form that takes
	 * money is strict; a contact form is not.
	 */
	public function form_is_strict( $form_id ) {
		return $this->form_has_payment( $form_id );
	}

	/**
	 * The reCAPTCHA action a form's token is minted with and checked against.
	 *
	 * ONE resolver, called from both token_field() and the validation paths.
	 *
	 * @param int|string $form_id Form id.
	 * @return string
	 */
	private function action_for( $form_id ) {
		return $this->form_has_payment( $form_id ) ? 'checkout' : 'submit';
	}

	/**
	 * Action names accepted for a form's token.
	 *
	 * @param int|string $form_id Form id.
	 * @return string[]
	 */
	private function accepted_actions( $form_id ) {
		return array( $this->action_for( $form_id ) );
	}

	/**
	 * The threshold context for a form.
	 *
	 * @param int|string $form_id Form id.
	 * @return string Context, resolving to option "gswp_threshold_{context}".
	 */
	private function context_for( $form_id ) {
		return $this->form_has_payment( $form_id ) ? 'checkout' : 'cf7_submit';
	}

	/**
	 * Read a memoized classification for a form.
	 *
	 * @param string     $bucket  Cache bucket.
	 * @param int|string $form_id Form id.
	 * @return mixed Cached value, or null on a miss.
	 */
	private function memo_get( $bucket, $form_id ) {
		return isset( $this->memo[ $bucket ][ (int) $form_id ] ) ? $this->memo[ $bucket ][ (int) $form_id ] : null;
	}

	/**
	 * Store a memoized classification for a form.
	 *
	 * @param string     $bucket  Cache bucket.
	 * @param int|string $form_id Form id.
	 * @param mixed      $value   Value to cache and return.
	 * @return mixed
	 */
	private function memo_set( $bucket, $form_id, $value ) {
		$this->memo[ $bucket ][ (int) $form_id ] = $value;

		return $value;
	}

	/**
	 * {@inheritDoc}
	 *
	 * CF7's own reCAPTCHA integration is global (one site key for every form)
	 * and v3 score-only. VERIFIED against modules/recaptcha/service.php:
	 * WPCF7_RECAPTCHA::is_active() is sitekey && secret. A third-party
	 * challenge plugin (hCaptcha / Turnstile) is out of core scope and is
	 * surfaced through GSWP_Foreign_Recaptcha rather than guessed at here.
	 */
	public function native_captcha_state( $form_id ) {
		if ( ! class_exists( 'WPCF7_RECAPTCHA' ) || ! method_exists( 'WPCF7_RECAPTCHA', 'get_instance' ) ) {
			return 'unknown';
		}

		$service = WPCF7_RECAPTCHA::get_instance();
		if ( ! is_object( $service ) || ! method_exists( $service, 'is_active' ) ) {
			return 'unknown';
		}

		return $service->is_active() ? 'v3' : 'off';
	}

	/**
	 * Per-form flags for the coverage report.
	 *
	 * Reporting surface, not on the provider interface — the registry guards
	 * this with method_exists(). Every flag is read from the stored form
	 * definition or a host-plugin API, never the request.
	 *
	 * @param int|string $form_id Form id.
	 * @return array<string,bool>
	 */
	public function audit_notes( $form_id ) {
		$form = $this->form( $form_id );

		$notes = array(
			'is_payment'             => $this->form_has_payment( $form_id ),
			'native_recaptcha_active'=> 'v3' === $this->native_captcha_state( $form_id ),
			'flamingo_active'        => defined( 'FLAMINGO_VERSION' ) || class_exists( 'Flamingo_Inbound_Message' ),
			'subscribers_only'       => false,
			'demo_mode'              => false,
			'has_legacy_recaptcha_tag' => false,
		);

		if ( null !== $form ) {
			$notes['subscribers_only'] = (bool) $form->is_true( 'subscribers_only' );
			$notes['demo_mode']        = (bool) $form->in_demo_mode();

			$tags = $form->scan_form_tags( array( 'type' => 'recaptcha' ) );
			$notes['has_legacy_recaptcha_tag'] = ! empty( $tags );
		}

		/**
		 * Filter the per-form coverage flags reported for a CF7 form.
		 *
		 * @param array $notes   Flags.
		 * @param int   $form_id Form id.
		 */
		return (array) apply_filters( 'gswp_cf7_audit_notes', $notes, (int) $form_id );
	}

	/**
	 * {@inheritDoc}
	 */
	public function last_injection( $form_id ) {
		$log = get_option( self::INJECTION_OPTION, array() );

		return is_array( $log ) && isset( $log[ (int) $form_id ] ) ? (int) $log[ (int) $form_id ] : 0;
	}

	/**
	 * Record that a token field reached the browser for this form.
	 *
	 * Written at most once per form per day.
	 *
	 * @param int $form_id Form id.
	 */
	private function record_injection( $form_id ) {
		$form_id = (int) $form_id;
		$log     = get_option( self::INJECTION_OPTION, array() );
		$log     = is_array( $log ) ? $log : array();

		if ( isset( $log[ $form_id ] ) && ( time() - (int) $log[ $form_id ] ) < DAY_IN_SECONDS ) {
			return;
		}

		$log[ $form_id ] = time();
		update_option( self::INJECTION_OPTION, $log, false );
	}

	/**
	 * {@inheritDoc}
	 */
	public function register_hooks( GSWP_Verifier $verifier ) {
		$this->verifier = $verifier;

		// VERIFIED against contact-form.php form_elements(): the
		// wpcf7_form_elements filter receives the rendered inner form HTML
		// (one argument); the form being rendered is WPCF7_ContactForm::get_current().
		// Appending our hidden field places it inside the <form> element.
		add_filter( 'wpcf7_form_elements', array( $this, 'inject_token_field' ), 10, 1 );

		// Non-payment enforcement. VERIFIED against submission.php spam():
		// apply_filters('wpcf7_spam', $spam, $submission). Priority 8 runs
		// before CF7's own reCAPTCHA verifier at 9. CF7 skips this filter
		// entirely for a subscribers_only form submitted by a capable user,
		// so that bypass is honoured without extra code here.
		add_filter( 'wpcf7_spam', array( $this, 'spam_filter' ), 8, 2 );

		// Payment enforcement, both Stripe passes. VERIFIED:
		// do_action_ref_array('wpcf7_before_send_mail', [$contact_form, &$abort, $submission]).
		// Priority 5 runs before wpcf7_stripe_before_send_mail at 10, so a
		// refusal can remove that action and no PaymentIntent is created.
		add_action( 'wpcf7_before_send_mail', array( $this, 'before_send_mail' ), 5, 3 );

		// Bind an admitted Pass 1 verdict to the PaymentIntent Stripe creates.
		// VERIFIED: get_result() applies wpcf7_submission_result($result, $submission)
		// and Stripe adds $result['stripe']['payment_intent']['id'] on Pass 1.
		add_filter( 'wpcf7_submission_result', array( $this, 'bind_payment_intent' ), 20, 2 );

		// Annotate a captured payment. VERIFIED: submit() fires
		// do_action('wpcf7_submit', $this, $result) with $result['status'].
		add_action( 'wpcf7_submit', array( $this, 'on_submit' ), 10, 2 );
	}

	/**
	 * Append the hidden token field to the rendered form elements.
	 *
	 * @param string $html Rendered inner form HTML.
	 * @return string
	 */
	public function inject_token_field( $html ) {
		if ( ! is_string( $html ) || ! method_exists( 'WPCF7_ContactForm', 'get_current' ) ) {
			return $html;
		}

		$form = WPCF7_ContactForm::get_current();
		if ( ! is_object( $form ) || ! method_exists( $form, 'id' ) ) {
			return $html;
		}

		$form_id = (int) $form->id();
		if ( ! $form_id || ! GSWP_Recaptcha_Loader::will_load() || ! $this->form_is_eligible( $form_id ) ) {
			return $html;
		}

		// Shares the page's single loader and the footer bootstrap, which
		// fills every .g-recaptcha-response and refreshes it before expiry.
		GSWP_Recaptcha_Loader::enqueue();

		$this->record_injection( $form_id );

		return $html . $this->token_field( $form_id );
	}

	/**
	 * The hidden token field markup for a form.
	 *
	 * @param int $form_id Form id.
	 * @return string
	 */
	private function token_field( $form_id ) {
		return sprintf(
			'<input type="hidden" name="%1$s" class="g-recaptcha-response" data-recaptcha-action="%2$s" data-gswp-spent-field="%3$s" value="" />'
			. '<input type="hidden" name="%3$s" value="" />',
			esc_attr( self::TOKEN_FIELD ),
			esc_attr( $this->action_for( $form_id ) ),
			esc_attr( self::SPENT_FIELD )
		);
	}

	/**
	 * Judge a non-payment submission in CF7's native spam channel.
	 *
	 * Payment forms are handled in before_send_mail() and pass through here
	 * untouched. Returning true files the submission as spam (the visitor sees
	 * CF7's spam message); returning the incoming value admits it.
	 *
	 * @param bool            $spam       Whether an earlier check flagged it.
	 * @param WPCF7_Submission $submission Submission.
	 * @return bool
	 */
	public function spam_filter( $spam, $submission ) {
		if ( $spam || ! is_object( $submission ) || ! method_exists( $submission, 'get_contact_form' ) ) {
			return $spam;
		}

		$form = $submission->get_contact_form();
		if ( ! is_object( $form ) || ! method_exists( $form, 'id' ) ) {
			return $spam;
		}

		$form_id = (int) $form->id();

		if ( ! $this->form_is_eligible( $form_id ) || $this->form_is_strict( $form_id ) ) {
			return $spam;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- CF7 verifies its own nonce; the token is read from the multipart body PHP put in $_POST.
		$token = isset( $_POST[ self::TOKEN_FIELD ] ) ? sanitize_text_field( wp_unslash( $_POST[ self::TOKEN_FIELD ] ) ) : '';

		if ( '' === $token ) {
			if ( $this->form_is_internal( $form_id ) ) {
				return $spam;
			}

			if ( 0 === $this->last_injection( $form_id ) ) {
				$this->log_error(
					sprintf(
						'COVERAGE GAP: Contact Form 7 #%d was submitted with no reCAPTCHA token and this plugin has no record of ever injecting one into it. The submission was allowed through unscored. Check that the form renders our token field.',
						$form_id
					)
				);
				do_action( 'gswp_form_coverage_gap', $this->id(), $form_id );

				return $spam;
			}

			// We inject into this form, so a submission without a token is
			// adversarial or broken client-side. A non-payment form files it
			// as spam rather than admitting it unscored.
			return $this->file_as_spam( $submission, $form_id, 'missing token', __( 'Anti-spam verification token is missing.', 'google-security-for-wordpress' ) );
		}

		$context = $this->context_for( $form_id );
		$actions = $this->accepted_actions( $form_id );
		$result  = $this->verifier->verify_token( $context, $actions, array(), null, $token );

		if ( is_wp_error( $result ) ) {
			$code = $result->get_error_code();

			// An action mismatch is a plugin or caching fault, never evidence
			// about the visitor. Google's actual score is still applied.
			if ( 'recaptcha_action_mismatch' === $code ) {
				$score     = $this->verifier->get_last_score();
				$threshold = floatval( get_option( 'gswp_threshold_' . $context, '0.5' ) );

				if ( null !== $score && $score < $threshold && ! $this->verifier->fraud_verdict_admits_low_score() ) {
					return $this->file_as_spam( $submission, $form_id, 'low score', $result->get_error_message() );
				}

				$this->log_error(
					sprintf(
						'Contact Form 7 #%d submitted a token whose action was "%s" but this form expects "%s". Admitted and flagged unverified. This is a plugin or caching fault, not a spam signal.',
						$form_id,
						$this->verifier->get_last_token_action(),
						implode( '" or "', $actions )
					)
				);

				return $spam;
			}

			return $this->file_as_spam( $submission, $form_id, $code, $result->get_error_message() );
		}

		return $spam;
	}

	/**
	 * File a non-payment submission as spam through CF7's native mechanism.
	 *
	 * @param WPCF7_Submission $submission Submission.
	 * @param int              $form_id    Form id.
	 * @param string           $reason     Short cause for the report.
	 * @param string           $detail     Customer-facing detail (logged).
	 * @return bool True (spam).
	 */
	private function file_as_spam( $submission, $form_id, $reason, $detail = '' ) {
		$submission->add_spam_log(
			array(
				'agent'  => 'google-security-for-wordpress',
				'reason' => sprintf(
					/* translators: %s: rejection cause. */
					__( 'reCAPTCHA: %s', 'google-security-for-wordpress' ),
					$reason
				),
			)
		);

		$this->record_rejection( $form_id, $reason );

		$this->log(
			sprintf(
				'Contact Form 7 #%d filed as spam (%s). %s',
				$form_id,
				$reason,
				wp_strip_all_tags( (string) $detail )
			)
		);

		return true;
	}

	/**
	 * Judge a Stripe payment form, on both passes.
	 *
	 * Runs at priority 5, before wpcf7_stripe_before_send_mail (10). Pass 1
	 * (no PaymentIntent in the request) is the only enforcement point: a
	 * refusal removes Stripe's action so no PaymentIntent is created and no
	 * card is ever authorised. Pass 2 (a PaymentIntent is present) admits a
	 * captured payment — the charge already happened client-side.
	 *
	 * @param WPCF7_ContactForm $contact_form Form.
	 * @param bool              $abort        Whether to abort sending mail.
	 * @param WPCF7_Submission  $submission   Submission.
	 */
	public function before_send_mail( $contact_form, &$abort, $submission ) {
		if ( ! is_object( $contact_form ) || ! method_exists( $contact_form, 'id' ) || ! is_object( $submission ) ) {
			return;
		}

		$form_id = (int) $contact_form->id();

		if ( ! $this->form_has_payment( $form_id ) || ! $this->form_is_eligible( $form_id ) ) {
			return;
		}

		// A verdict belongs to one submission.
		unset( $this->pending_pass1[ $form_id ] );

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- read only to classify the pass; CF7 Stripe verifies its own PI hash.
		$pi_id = isset( $_POST['_wpcf7_stripe_payment_intent'] ) ? sanitize_text_field( wp_unslash( $_POST['_wpcf7_stripe_payment_intent'] ) ) : '';

		if ( '' !== $pi_id ) {
			$this->payment_pass2( $form_id, $pi_id, $abort, $submission );

			return;
		}

		$this->payment_pass1( $form_id, $abort, $submission );
	}

	/**
	 * Pass 1: score the token before Stripe creates a PaymentIntent.
	 *
	 * @param int              $form_id    Form id.
	 * @param bool             $abort      Abort flag, by reference.
	 * @param WPCF7_Submission $submission Submission.
	 */
	private function payment_pass1( $form_id, &$abort, $submission ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- CF7 verifies its own nonce.
		$token = isset( $_POST[ self::TOKEN_FIELD ] ) ? sanitize_text_field( wp_unslash( $_POST[ self::TOKEN_FIELD ] ) ) : '';

		if ( '' === $token ) {
			if ( $this->form_is_internal( $form_id ) ) {
				return;
			}

			if ( 0 === $this->last_injection( $form_id ) ) {
				$this->log_error(
					sprintf(
						'COVERAGE GAP: Contact Form 7 #%d (payment) was submitted with no reCAPTCHA token and this plugin has no record of ever injecting one into it. The submission was allowed through unscored.',
						$form_id
					)
				);
				do_action( 'gswp_form_coverage_gap', $this->id(), $form_id );

				return;
			}

			// Payment forms fail closed on a missing token.
			$this->refuse_payment( $form_id, $abort, $submission, 'missing token', __( 'We could not verify this submission. Please refresh the page and try again.', 'google-security-for-wordpress' ) );

			return;
		}

		// A re-post after a failed Pass 1 may carry a fresh token; the
		// companion field still names the token that was refused. Replay the
		// refusal rather than giving the attempt a second roll.
		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		$spent = isset( $_POST[ self::SPENT_FIELD ] ) ? sanitize_text_field( wp_unslash( $_POST[ self::SPENT_FIELD ] ) ) : '';
		if ( '' !== $spent && $spent !== $token ) {
			$replayed = $this->replay_failed_verdict( $form_id, $spent );
			if ( null !== $replayed ) {
				$this->refuse_payment( $form_id, $abort, $submission, 'replayed refusal', $replayed );

				return;
			}
		}

		// A failed verdict held for this exact token (a same-token re-post).
		$held = $this->redeem_failed_verdict( $form_id, $token );
		if ( null !== $held ) {
			$this->refuse_payment( $form_id, $abort, $submission, 'replayed refusal', $held );

			return;
		}

		$event_extra = $this->payment_context( $form_id, $submission );
		$result      = $this->verifier->verify_token( 'checkout', array( 'checkout' ), $event_extra, null, $token );

		$name = $this->verifier->get_last_assessment_name();
		if ( '' !== $name ) {
			$this->pending_assessment[ $form_id ] = $name;
		}

		if ( is_wp_error( $result ) ) {
			$message = wp_strip_all_tags( $result->get_error_message() );
			$this->remember_failed_verdict( $form_id, $token, $message );
			$this->refuse_payment( $form_id, $abort, $submission, $result->get_error_code(), $message );

			return;
		}

		// Transaction Defense verdict. A cleared fraud verdict already
		// outranks a low score inside verify_token(); this is the block on a
		// high-risk payment the score admitted.
		$risk = $this->verifier->get_last_fraud_risk();
		if ( null !== $risk && '1' === get_option( 'gswp_txn_block', '0' ) ) {
			$threshold = floatval( get_option( 'gswp_threshold_txn', '0.8' ) );
			if ( $risk >= $threshold ) {
				do_action(
					'gswp_checkout_blocked',
					$risk,
					$threshold,
					array(
						'source'     => 'contact-form-7',
						'assessment' => $name,
						'form_id'    => $form_id,
					)
				);

				$message = __( 'This transaction was flagged as high risk and cannot be completed. Please contact us if you believe this is a mistake.', 'google-security-for-wordpress' );
				$this->remember_failed_verdict( $form_id, $token, $message );
				$this->refuse_payment( $form_id, $abort, $submission, 'transaction risk', $message );

				return;
			}
		}

		// Admitted. Stripe creates the PaymentIntent at priority 10; the
		// wpcf7_submission_result filter binds this verdict to its id.
		$this->pending_pass1[ $form_id ] = true;
	}

	/**
	 * Pass 2: admit a captured payment, redeeming the Pass 1 verdict.
	 *
	 * The card was captured client-side between the passes. CF7's own
	 * wpcf7_stripe_skip_spam_check has verified the PI succeeded and its
	 * parameters hash matches, so a missing binding must ADMIT, never refuse:
	 * refusing would strand a captured payment.
	 *
	 * @param int              $form_id    Form id.
	 * @param string           $pi_id      PaymentIntent id from the request.
	 * @param bool             $abort      Abort flag, by reference.
	 * @param WPCF7_Submission $submission Submission.
	 */
	private function payment_pass2( $form_id, $pi_id, &$abort, $submission ) {
		$binding = $this->redeem_pi_binding( $form_id, $pi_id );

		if ( null === $binding ) {
			$this->log(
				sprintf(
					'Contact Form 7 #%d Pass 2 carried PaymentIntent %s with no held Pass 1 verdict (expired or never bound). Admitted: the payment was already captured client-side and CF7 verified the PI. No charge is refused at this stage.',
					$form_id,
					$pi_id
				)
			);

			return;
		}

		if ( ! empty( $binding['ok'] ) ) {
			if ( '' !== (string) $binding['assessment'] ) {
				$this->pending_assessment[ $form_id ] = (string) $binding['assessment'];
			}

			return;
		}

		// Defensive: a failed binding should never reach Pass 2 (a refused
		// Pass 1 creates no PI). Refuse without re-assessing.
		$this->refuse_payment( $form_id, $abort, $submission, 'replayed refusal', __( 'We could not verify this submission. Please refresh the page and try again.', 'google-security-for-wordpress' ) );
	}

	/**
	 * Refuse a payment neutrally, before Stripe creates a PaymentIntent.
	 *
	 * Removes Stripe's before_send_mail action so no PaymentIntent is created
	 * and no card is authorised, sets $abort, and writes a NEUTRAL response.
	 * The status becomes 'aborted', never 'spam' — a payment is never told it
	 * looks like spam.
	 *
	 * @param int              $form_id    Form id.
	 * @param bool             $abort      Abort flag, by reference.
	 * @param WPCF7_Submission $submission Submission.
	 * @param string           $reason     Short cause for the report.
	 * @param string           $message    Customer-facing message.
	 */
	private function refuse_payment( $form_id, &$abort, $submission, $reason, $message ) {
		remove_action( 'wpcf7_before_send_mail', 'wpcf7_stripe_before_send_mail', 10 );

		$abort = true;
		$submission->set_response( $message );

		$this->record_rejection( $form_id, $reason );

		$this->log(
			sprintf(
				'Contact Form 7 #%d payment refused (%s); no PaymentIntent was created. %s',
				$form_id,
				$reason,
				wp_strip_all_tags( (string) $message )
			)
		);
	}

	/**
	 * Bind an admitted Pass 1 verdict to the PaymentIntent Stripe created.
	 *
	 * @param array            $result     Submission result props.
	 * @param WPCF7_Submission $submission Submission.
	 * @return array Unchanged result.
	 */
	public function bind_payment_intent( $result, $submission ) {
		if ( ! is_array( $result ) || ! is_object( $submission ) || ! method_exists( $submission, 'get_contact_form' ) ) {
			return $result;
		}

		$form = $submission->get_contact_form();
		if ( ! is_object( $form ) || ! method_exists( $form, 'id' ) ) {
			return $result;
		}

		$form_id = (int) $form->id();
		if ( empty( $this->pending_pass1[ $form_id ] ) ) {
			return $result;
		}

		unset( $this->pending_pass1[ $form_id ] );

		$pi_id = isset( $result['stripe']['payment_intent']['id'] ) ? (string) $result['stripe']['payment_intent']['id'] : '';
		if ( '' === $pi_id ) {
			return $result;
		}

		set_transient(
			$this->pi_key( $pi_id ),
			array(
				'form'       => $form_id,
				'ok'         => true,
				'assessment' => isset( $this->pending_assessment[ $form_id ] ) ? (string) $this->pending_assessment[ $form_id ] : '',
			),
			self::PI_TTL
		);

		return $result;
	}

	/**
	 * Annotate a captured payment for Transaction Defense.
	 *
	 * @param WPCF7_ContactForm $contact_form Form.
	 * @param array             $result       Submission result.
	 */
	public function on_submit( $contact_form, $result ) {
		if ( ! is_object( $contact_form ) || ! method_exists( $contact_form, 'id' ) || ! is_array( $result ) ) {
			return;
		}

		$form_id = (int) $contact_form->id();

		if ( ! $this->form_has_payment( $form_id ) || ! empty( $this->annotated[ $form_id ] ) ) {
			return;
		}

		if ( ! isset( $result['status'] ) || 'mail_sent' !== $result['status'] ) {
			return;
		}

		$name = isset( $this->pending_assessment[ $form_id ] ) ? (string) $this->pending_assessment[ $form_id ] : '';
		if ( '' === $name || ! class_exists( 'GSWP_Transaction_Defense' ) ) {
			return;
		}

		$sent = GSWP_Transaction_Defense::annotate_assessment( $name, 'LEGITIMATE', 'PAYMENT_CAPTURE' );
		if ( $sent ) {
			$this->annotated[ $form_id ] = true;
		}
	}

	/**
	 * Build transactionData for a Stripe payment form.
	 *
	 * Mirrors the Gravity Forms / Fluent Forms minimum: Google's fraud model
	 * needs a billing region code and postal code. CF7's built-in Stripe
	 * collects only a receipt email, so without a site-supplied billing
	 * mapping this returns empty and GSWP_Verifier degrades to a plain score
	 * rather than sending a partial object the API rejects. The minor-unit
	 * amount conversion is implemented regardless and unit-tested.
	 *
	 * @param int              $form_id    Form id.
	 * @param WPCF7_Submission $submission Submission.
	 * @return array Event extras, or empty.
	 */
	private function payment_context( $form_id, $submission ) {
		if ( 'enterprise' !== get_option( 'gswp_key_type', 'classic' ) ) {
			return array();
		}
		if ( '1' !== get_option( 'gswp_txn_defense', '0' ) ) {
			return array();
		}

		$tag = $this->stripe_tag( $form_id );
		if ( null === $tag ) {
			return array();
		}

		$amount   = (int) $tag->get_option( 'amount', 'int', true );
		$currency = strtoupper( (string) $tag->get_option( 'currency', '[a-zA-Z]{3}', true ) );

		/**
		 * Supply a billing address for a CF7 Stripe payment.
		 *
		 * Core CF7 Stripe collects no billing address. A site that gathers one
		 * (custom fields, an add-on) can map it here so the fraud model runs.
		 * Expected keys: regionCode, postalCode, and optionally recipient,
		 * locality, administrativeArea, address (array of lines).
		 *
		 * @param array $billing   Billing address components.
		 * @param int   $form_id   Form id.
		 * @param mixed $submission Submission.
		 */
		$billing = (array) apply_filters( 'gswp_cf7_billing_address', array(), (int) $form_id, $submission );
		$billing = array_filter(
			$billing,
			static function ( $value ) {
				return '' !== $value && null !== $value;
			}
		);

		if ( empty( $billing['regionCode'] ) || empty( $billing['postalCode'] ) ) {
			return array();
		}

		$transaction = array(
			'paymentMethod'  => 'stripe',
			'currencyCode'   => $currency,
			'value'          => $this->minor_to_major( $amount, $currency ),
			'billingAddress' => $billing,
		);

		$email = $submission->get_posted_data( 'your-email' );
		if ( is_string( $email ) && '' !== $email ) {
			$transaction['user'] = array( 'email' => $email );
		}

		return array(
			'transactionData' => $transaction,
			'fraudPrevention' => 'ENABLED',
		);
	}

	/**
	 * Convert a Stripe minor-unit amount to major units.
	 *
	 * Stripe quotes amounts in the currency's smallest unit. Most currencies
	 * divide by 100; zero-decimal currencies (JPY, KRW, ...) divide by 1 and
	 * three-decimal currencies (KWD, BHD, ...) divide by 1000. VERIFIED against
	 * Stripe's documented currency list.
	 *
	 * @param int    $minor    Amount in minor units.
	 * @param string $currency ISO 4217 code (any case).
	 * @return float
	 */
	private function minor_to_major( $minor, $currency ) {
		$currency = strtoupper( (string) $currency );

		$zero_decimal = array( 'BIF', 'CLP', 'DJF', 'GNF', 'JPY', 'KMF', 'KRW', 'MGA', 'PYG', 'RWF', 'UGX', 'VND', 'VUV', 'XAF', 'XOF', 'XPF' );
		$three_decimal = array( 'BHD', 'IQD', 'JOD', 'KWD', 'LYD', 'OMR', 'TND' );

		if ( in_array( $currency, $zero_decimal, true ) ) {
			return (float) $minor;
		}

		if ( in_array( $currency, $three_decimal, true ) ) {
			return (float) $minor / 1000;
		}

		return (float) $minor / 100;
	}

	/**
	 * Transient key for a token's failed Pass 1 verdict.
	 *
	 * @param string $token Token.
	 * @return string
	 */
	private function precheck_key( $token ) {
		return self::PRECHECK_PREFIX . substr( hash( 'sha256', (string) $token ), 0, 32 );
	}

	/**
	 * Transient key binding a verdict to a PaymentIntent id.
	 *
	 * @param string $pi_id PaymentIntent id.
	 * @return string
	 */
	private function pi_key( $pi_id ) {
		return self::PI_PREFIX . substr( hash( 'sha256', (string) $pi_id ), 0, 32 );
	}

	/**
	 * Keep a FAILED Pass 1 verdict for the token it refused.
	 *
	 * @param int    $form_id Form id.
	 * @param string $token   Token refused.
	 * @param string $message Refusal message.
	 */
	private function remember_failed_verdict( $form_id, $token, $message ) {
		set_transient(
			$this->precheck_key( $token ),
			array(
				'form'    => (int) $form_id,
				'ok'      => false,
				'message' => (string) $message,
			),
			self::PRECHECK_TTL
		);
	}

	/**
	 * Redeem a failed verdict held for this exact token, if any.
	 *
	 * @param int    $form_id Form id.
	 * @param string $token   Submitted token.
	 * @return string|null Message to replay, or null.
	 */
	private function redeem_failed_verdict( $form_id, $token ) {
		$verdict = get_transient( $this->precheck_key( $token ) );

		if ( ! is_array( $verdict ) || ! isset( $verdict['form'], $verdict['ok'] )
			|| (int) $verdict['form'] !== (int) $form_id || $verdict['ok'] ) {
			return null;
		}

		return '' !== (string) $verdict['message']
			? (string) $verdict['message']
			: __( 'We could not verify this submission. Please refresh the page and try again.', 'google-security-for-wordpress' );
	}

	/**
	 * The message of a failed verdict held for a SPENT token.
	 *
	 * The companion field is client-controlled, so it may only ever make a
	 * request fail the way its own earlier attempt already failed. Omitting or
	 * forging it falls through to ordinary scoring.
	 *
	 * @param int    $form_id Form id.
	 * @param string $spent   Token the companion field names.
	 * @return string|null
	 */
	private function replay_failed_verdict( $form_id, $spent ) {
		$message = $this->redeem_failed_verdict( $form_id, $spent );

		if ( null !== $message ) {
			$this->log(
				sprintf(
					'Contact Form 7 #%d: a re-post after a failed Pass 1 carried a fresh token; replayed the earlier refusal without assessing it.',
					$form_id
				)
			);
		}

		return $message;
	}

	/**
	 * Redeem the Pass 1 verdict bound to a PaymentIntent id.
	 *
	 * A passing binding is single use: it admits the one Pass 2 completion and
	 * is gone. A failing binding is kept.
	 *
	 * @param int    $form_id Form id.
	 * @param string $pi_id   PaymentIntent id.
	 * @return array{ok:bool,assessment:string}|null
	 */
	private function redeem_pi_binding( $form_id, $pi_id ) {
		$key     = $this->pi_key( $pi_id );
		$binding = get_transient( $key );

		if ( ! is_array( $binding ) || ! isset( $binding['form'], $binding['ok'] ) || (int) $binding['form'] !== (int) $form_id ) {
			return null;
		}

		if ( $binding['ok'] ) {
			delete_transient( $key );
		}

		return array(
			'ok'         => (bool) $binding['ok'],
			'assessment' => isset( $binding['assessment'] ) ? (string) $binding['assessment'] : '',
		);
	}

	/**
	 * Record why a form's last submission was rejected. Throttled.
	 *
	 * @param int    $form_id Form id.
	 * @param string $reason  Error code.
	 */
	private function record_rejection( $form_id, $reason ) {
		$form_id = (int) $form_id;
		$reason  = (string) $reason;

		$log = get_option( self::REJECTION_OPTION, array() );
		$log = is_array( $log ) ? $log : array();

		if ( isset( $log[ $form_id ] )
			&& isset( $log[ $form_id ]['reason'], $log[ $form_id ]['time'] )
			&& $log[ $form_id ]['reason'] === $reason
			&& ( time() - (int) $log[ $form_id ]['time'] ) < 5 * MINUTE_IN_SECONDS
		) {
			return;
		}

		$log[ $form_id ] = array(
			'reason' => $reason,
			'time'   => time(),
		);

		update_option( self::REJECTION_OPTION, $log, false );
	}

	/**
	 * Why a form's last submission was rejected, for the coverage report.
	 *
	 * @param int|string $form_id Form id.
	 * @return array{reason:string,time:int}|null
	 */
	public function last_rejection( $form_id ) {
		$log = get_option( self::REJECTION_OPTION, array() );

		if ( ! is_array( $log ) || ! isset( $log[ (int) $form_id ] ) ) {
			return null;
		}

		$entry = $log[ (int) $form_id ];

		return array(
			'reason' => isset( $entry['reason'] ) ? (string) $entry['reason'] : '',
			'time'   => isset( $entry['time'] ) ? (int) $entry['time'] : 0,
		);
	}

	/**
	 * The reCAPTCHA action and threshold context resolved for a form.
	 *
	 * @param int|string $form_id Form id.
	 * @return array
	 */
	public function form_policy( $form_id ) {
		return array(
			'action'   => $this->action_for( $form_id ),
			'context'  => $this->context_for( $form_id ),
			'account'  => '',
			'password' => false,
			'internal' => $this->form_is_internal( $form_id ),
		);
	}

	/**
	 * Log at warning level.
	 *
	 * @param string $message Log message.
	 */
	private function log( $message ) {
		GSWP_Log::warning( $message );
	}

	/**
	 * Log a coverage gap at error level.
	 *
	 * @param string $message Log message.
	 */
	private function log_error( $message ) {
		GSWP_Log::error( $message );
	}
}