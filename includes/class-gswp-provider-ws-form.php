<?php
/**
 * WS Form Provider
 *
 * Makes this plugin the reCAPTCHA implementation for WS Form (LITE & PRO), to
 * the same specification as GSWP_Provider_Gravity_Forms,
 * GSWP_Provider_Fluent_Forms and GSWP_Provider_Contact_Form_7.
 *
 * Like the other providers it NEVER switches WS Form's own reCAPTCHA off and
 * never writes to a WS Form option. Detection drives the coverage report and
 * the operator notice (GSWP_Foreign_Recaptcha); retiring the host plugin's
 * captcha is the operator's action.
 *
 * ---------------------------------------------------------------------------
 * VERIFICATION STATUS
 *
 * Every binding in this file has been read directly from installed source on
 * test.onedog.solutions: WS Form PRO 1.12.3 (core/class-ws-form-submit.php,
 * core/class-ws-form-action.php, core/class-ws-form-form.php,
 * actions/class-ws-form-action-database.php, api/class-ws-form-api-submit.php,
 * includes/class-ws-form-config.php, public/js/ws-form-public.js,
 * public/js/ws-form-public-captcha.js, shared/js/ws-form.js) and WS Form PRO -
 * Stripe Elements 1.5.8 (ws-form-stripe-elements.php,
 * js/ws-form-public-stripe-elements.js). See docs/plans/AUDIT-ws-form-source.md.
 * Nothing here should be treated as verified for a different major version.
 *
 * SOURCE-PENDING: the User Management, PayPal Checkout, Authorize.Net, Mollie
 * and ConvesioPay add-ons were NOT installed on the inspection site. Their
 * action ids and feed meta are unknown and are NOT guessed here. Account
 * classification and the extra payment action ids are filterable
 * (gswp_wsf_account_type, gswp_wsf_account_action_ids,
 * gswp_wsf_payment_action_ids) so a site can correct them without a release.
 * Only 'stripeelements' is a verified payment action id.
 *
 * Four WS Form specifics carry more weight than any hook name:
 *
 *   1. SUBMISSION TRANSPORT. WS Form posts an AJAX FormData body built from
 *      the live form DOM. Hidden fields declared through the
 *      `wsf_submit_hidden_fields` filter are added to the DOM by
 *      form_add_hidden_input() at post time (shared/js/ws-form.js), so the
 *      token input only exists during a post. The shared footer bootstrap
 *      fills it from its cached token in a `wsf-{mode}-before-ajax` handler;
 *      the token is read from $_POST here.
 *
 *   2. TWO ENFORCEMENT CHANNELS. A non-payment form is scored in
 *      `wsf_submit_validate` and, when below threshold, filed as spam through
 *      the native `wsf_submit_spam_check` filter (return 100). The database
 *      action then writes status='spam' and every other action is skipped,
 *      while the AJAX response stays success-shaped — WS Form's own
 *      "Spam detected" error branch is unreachable dead code in 1.12.3, so
 *      the visitor sees a normal success. A strict form (payment / account
 *      creation) is refused in `wsf_submit_validate` by returning a
 *      {action:'message'} validation action: WS Form then runs NO actions
 *      (no database record, no PaymentIntent) and shows the neutral message.
 *      A payment is never told it looks like spam and never filed as spam.
 *
 *   3. STRIPE CHARGE TIMING. The pay button posts with post_mode='save' and
 *      wsf_stripe_elements_mode='init'; the add-on creates a PaymentIntent
 *      (no charge) and returns a client_secret JS trigger. The browser then
 *      captures the card client-side (stripe.confirmCardPayment) and
 *      re-submits as a full 'submit' pass with mode='success' and the
 *      paymentIntent JSON. The charge happens BETWEEN the passes, so the
 *      init pass is the only enforcement point. The success pass must ADMIT
 *      a captured payment: the add-on itself re-fetches the PI from Stripe
 *      and requires status 'succeeded'. The init verdict is carried to the
 *      success pass by a transient bound to the submit hash (WS Form reuses
 *      the same submit record across passes via wsf_hash), cross-checked
 *      against a PaymentIntent-id binding.
 *
 *   4. SAVE & CONTINUE. post_mode='save' is ALSO WS Form's Save & Continue
 *      mode, and it is indistinguishable from a Stripe init pass by mode
 *      alone — the discriminator is the wsf_stripe_elements_mode query var.
 *      A plain save (no Stripe mode) is never blocked and never scored: it
 *      writes a draft, runs no submit actions, and blocking it would destroy
 *      a visitor's saved progress.
 * ---------------------------------------------------------------------------
 *
 * @package Google_Security_For_WordPress
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class GSWP_Provider_WS_Form implements GSWP_Form_Provider {

	/**
	 * Name of the hidden token field injected into WS Form forms.
	 *
	 * Declared through wsf_submit_hidden_fields and rendered client-side at
	 * post time. The class attribute is what matters — the shared footer
	 * bootstrap fills every .g-recaptcha-response on the page.
	 */
	const TOKEN_FIELD = '_gswp_recaptcha_token';

	/**
	 * Companion field holding the token the last submit spent.
	 *
	 * A back-reference and nothing more: it lets a re-post after a FAILED
	 * init pass replay that refusal even when the bootstrap has already put
	 * a fresh token in TOKEN_FIELD. It can only ever replay a failure, never
	 * admit anything. See replay_failed_verdict().
	 */
	const SPENT_FIELD = '_gswp_wsf_spent';

	/**
	 * Transient prefix for a FAILED init-pass verdict, keyed by token hash.
	 */
	const PRECHECK_PREFIX = 'gswp_wsf_pv_';

	/**
	 * Transient prefix binding an admitted init-pass verdict to the submit
	 * hash. WS Form reuses the same submit record (and hash) on the Stripe
	 * success pass, so the hash is the stable correlation key.
	 */
	const HASH_PREFIX = 'gswp_wsf_hv_';

	/**
	 * Transient prefix binding an init-pass verdict to a Stripe PaymentIntent
	 * id, read from the client_secret JS trigger. Cross-check for the hash
	 * binding.
	 */
	const PI_PREFIX = 'gswp_wsf_pi_';

	/**
	 * How long a failed init-pass verdict stays replayable.
	 */
	const PRECHECK_TTL = 15 * MINUTE_IN_SECONDS;

	/**
	 * How long an init → success verdict binding stays redeemable. Covers a
	 * 3-D Secure challenge between creating the PI and confirming the card.
	 */
	const BINDING_TTL = 30 * MINUTE_IN_SECONDS;

	/**
	 * Option recording, per form, when a token field was last injected.
	 */
	const INJECTION_OPTION = 'gswp_wsf_injection_log';

	/**
	 * Option recording, per form, why the last submission was rejected.
	 */
	const REJECTION_OPTION = 'gswp_wsf_last_rejection';

	/**
	 * Option listing form ids that are never submitted by a visitor.
	 *
	 * An operator declaration, never inferred from the request. It suppresses
	 * exactly one thing — the missing-token alarm — and nothing else. A
	 * submission carrying a token is scored whatever this says.
	 */
	const INTERNAL_OPTION = 'gswp_wsf_internal_forms';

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
	 * Non-payment spam verdicts stashed during wsf_submit_validate, awaiting
	 * the wsf_submit_spam_check filter to apply them. Keyed by form id.
	 *
	 * @var array<int,array{reason:string,detail:string,score:string}>
	 */
	private $spam_verdicts = array();

	/**
	 * Assessment name captured during the init pass, restored on the success
	 * pass for annotation. Keyed by form id.
	 *
	 * @var array<int,string>
	 */
	private $pending_assessment = array();

	/**
	 * Forms whose init pass was admitted this request, keyed by form id,
	 * value the submit hash the verdict is bound to.
	 *
	 * @var array<int,string>
	 */
	private $pending_pass1 = array();

	/**
	 * PaymentIntent ids this request proved were bound by our own init pass,
	 * keyed by form id.
	 *
	 * The only server-authored payment identifier available: derived in
	 * bind_payment_intent() from the client_secret the Stripe add-on itself
	 * generated, never from a request field. Used to gate the PAYMENT_CAPTURE
	 * annotation — see on_submit_complete().
	 *
	 * @var array<int,string>
	 */
	private $verified_pi = array();

	/**
	 * Forms whose payment capture has already been annotated this request.
	 *
	 * @var array<int,bool>
	 */
	private $annotated = array();

	/**
	 * Forms whose payment was refused this request (action gate backstop).
	 *
	 * @var array<int,bool>
	 */
	private $refused = array();

	/**
	 * Forms whose token field was declared during this request's render, keyed
	 * by form id => wire action name.
	 *
	 * wsf_submit_hidden_fields fires while the form is being rendered, so this
	 * is exactly the set of forms on the page — no need to walk every form in
	 * the database on every front-end request to build the client map.
	 *
	 * @var array<int,string>
	 */
	private $rendered = array();

	/**
	 * {@inheritDoc}
	 */
	public function id() {
		return 'ws-form';
	}

	/**
	 * {@inheritDoc}
	 */
	public function label() {
		return 'WS Form';
	}

	/**
	 * {@inheritDoc}
	 */
	public function is_active() {
		return defined( 'WS_FORM_VERSION' ) && class_exists( 'WS_Form_Submit' ) && function_exists( 'wsf_form_get_all' );
	}

	/**
	 * {@inheritDoc}
	 *
	 * VERIFIED: wsf_form_get_all( $published = false, $order_by = 'label',
	 * $order = 'ASC' ) in includes/functions.php. Only published forms render
	 * on the front end, so only they are reported.
	 */
	public function forms() {
		if ( ! $this->is_active() ) {
			return array();
		}

		$forms = wsf_form_get_all( true );
		if ( ! is_array( $forms ) ) {
			return array();
		}

		$out = array();
		foreach ( $forms as $form ) {
			$id    = is_object( $form ) && isset( $form->id ) ? (int) $form->id : ( is_array( $form ) && isset( $form['id'] ) ? (int) $form['id'] : 0 );
			$label = is_object( $form ) && isset( $form->label ) ? (string) $form->label : ( is_array( $form ) && isset( $form['label'] ) ? (string) $form['label'] : '' );
			if ( $id ) {
				$out[ $id ] = $label;
			}
		}

		return $out;
	}

	/**
	 * A WS Form form object by id, memoized.
	 *
	 * VERIFIED: wsf_form_get_object( $form_id, $get_meta = true,
	 * $get_groups = true ) throws on an invalid id, so it is wrapped.
	 *
	 * @param int|string $form_id Form id.
	 * @return object|null
	 */
	private function form( $form_id ) {
		$form_id = (int) $form_id;
		if ( isset( $this->memo['form'][ $form_id ] ) ) {
			return $this->memo['form'][ $form_id ];
		}

		$form = null;
		if ( $form_id && function_exists( 'wsf_form_get_object' ) ) {
			try {
				$object = wsf_form_get_object( $form_id );
				if ( is_object( $object ) ) {
					$form = $object;
				}
			} catch ( Exception $e ) {
				$form = null;
			}
		}

		$this->memo['form'][ $form_id ] = $form;

		return $form;
	}

	/**
	 * A form's fields, normalized to objects, memoized.
	 *
	 * VERIFIED: WS_Form_Common::get_fields_from_form( $form_object,
	 * $no_cache = false, ... ) is the same accessor the Stripe add-on uses.
	 *
	 * $no_cache MUST be true. The accessor caches into a form-agnostic
	 * `public static $fields` in class-ws-form-common.php which is never
	 * reset for the life of the request, so the second call — for a
	 * DIFFERENT form — returns the first form's fields. The coverage audit
	 * walks every form on the site in one request, so relying on that cache
	 * would classify each form using its predecessor's captcha, password
	 * and Stripe fields. Our own per-form memo is the cache we want.
	 *
	 * @param int|string $form_id Form id.
	 * @return array<int,object>
	 */
	private function fields( $form_id ) {
		$cached = $this->memo_get( 'fields', $form_id );
		if ( null !== $cached ) {
			return $cached;
		}

		$form   = $this->form( $form_id );
		$fields = array();

		if ( null !== $form && method_exists( 'WS_Form_Common', 'get_fields_from_form' ) ) {
			$raw = WS_Form_Common::get_fields_from_form( $form, true );
			if ( is_array( $raw ) ) {
				foreach ( $raw as $field ) {
					if ( is_object( $field ) ) {
						$fields[] = $field;
					} elseif ( is_array( $field ) ) {
						$fields[] = (object) $field;
					}
				}
			}
		}

		return $this->memo_set( 'fields', $form_id, $fields );
	}

	/**
	 * A form's configured action rows, memoized.
	 *
	 * VERIFIED against WS_Form_Action::get_form_actions(): actions live in
	 * form meta 'action' as a data grid; each row's data[1] is the JSON
	 * config carrying 'id', and a row with a non-empty 'disabled' is skipped.
	 *
	 * @param int|string $form_id Form id.
	 * @return array<int,array<string,mixed>>
	 */
	private function action_rows( $form_id ) {
		$cached = $this->memo_get( 'actions', $form_id );
		if ( null !== $cached ) {
			return $cached;
		}

		$rows = array();
		$form = $this->form( $form_id );

		if ( null !== $form && method_exists( 'WS_Form_Common', 'get_object_meta_value' ) ) {
			$grid = WS_Form_Common::get_object_meta_value( $form, 'action', null );
			if ( is_object( $grid ) && isset( $grid->groups[0]->rows ) && is_array( $grid->groups[0]->rows ) ) {
				foreach ( $grid->groups[0]->rows as $row ) {
					if ( ! is_object( $row ) || ( isset( $row->disabled ) && '' !== $row->disabled ) ) {
						continue;
					}
					// Core ignores rows whose data is not exactly
					// [ label, config_json ] — see get_form_actions().
					if ( ! isset( $row->data ) || 2 !== count( (array) $row->data ) || ! isset( $row->data[1] ) ) {
						continue;
					}
					$config = json_decode( (string) $row->data[1], true );
					if ( is_array( $config ) && ! empty( $config['id'] ) ) {
						$rows[] = $config;
					}
				}
			}
		}

		return $this->memo_set( 'actions', $form_id, $rows );
	}

	/**
	 * Verified payment action ids, extensible by filter.
	 *
	 * Only 'stripeelements' is source-verified (Stripe Elements 1.5.8). The
	 * PayPal Checkout, Authorize.Net, Mollie and ConvesioPay add-ons were not
	 * installed for inspection; their ids are source-pending and must be
	 * added by a site that has verified them, never guessed here.
	 *
	 * @return string[]
	 */
	private function payment_action_ids() {
		$ids = array( 'stripeelements' );

		/**
		 * Filter the WS Form action ids that take payment.
		 *
		 * @param string[] $ids Verified action ids.
		 */
		$filtered = apply_filters( 'gswp_wsf_payment_action_ids', $ids );

		return is_array( $filtered ) ? array_values( array_filter( array_map( 'strval', $filtered ) ) ) : $ids;
	}

	/**
	 * Whether WS Form will actually run an action id.
	 *
	 * VERIFIED: WS_Form_Action::$actions is a public static registry, and
	 * get_form_actions() drops any row whose id is absent from it. A form
	 * left behind by a deactivated payment add-on therefore takes no money,
	 * and classifying it as payment would fail closed on what is now an
	 * ordinary contact form.
	 *
	 * An EMPTY registry means the action engine has not booted yet, not that
	 * every add-on is gone. In that state we cannot tell, so we answer true
	 * and keep the pessimistic classification.
	 *
	 * @param string $action_id Action id.
	 * @return bool
	 */
	private function action_is_registered( $action_id ) {
		if ( ! class_exists( 'WS_Form_Action' ) || ! property_exists( 'WS_Form_Action', 'actions' ) ) {
			return true;
		}

		$registered = WS_Form_Action::$actions;
		if ( ! is_array( $registered ) || empty( $registered ) ) {
			return true;
		}

		return isset( $registered[ $action_id ] );
	}

	/**
	 * {@inheritDoc}
	 *
	 * A form takes payment when EITHER a configured, enabled action row carries
	 * a payment action id, OR it carries a Stripe card field. Derived from the
	 * stored form definition, never the request. An unreadable form fails
	 * closed, per this class's standing rule.
	 *
	 * The field signal is not a belt-and-braces extra — it is the primary one.
	 * VERIFIED: the stri_el_cc field's own mask_field (stripe.php L1736) renders
	 * the hidden inputs wsf_stripe_elements_mode / _json / _token / _field_id,
	 * and actions_post_save() / actions_post_submit() (stripe.php L324, L369)
	 * build the Stripe action config from those posted vars and append it to
	 * the action list themselves. Nothing reads a stored action row to decide
	 * whether to charge. So the normal WS Form workflow — drag a Stripe Card
	 * field onto a form, which IS the pay button — takes payment with no
	 * "Pay with Stripe Elements" action row configured at all. Classifying on
	 * action rows alone would score such a form as an ordinary contact form:
	 * a low-score carding attempt would be filed as spam (skipping the Stripe
	 * action) while the visitor is shown a success message, and the token would
	 * be minted for 'submit' rather than 'checkout'.
	 *
	 * stri_el_checkout is deliberately NOT a signal: its mask (stripe.php
	 * L1936) is only a button, it renders none of the transport inputs, and on
	 * its own it cannot start a payment.
	 */
	public function form_has_payment( $form_id ) {
		$cached = $this->memo_get( 'payment', $form_id );
		if ( null !== $cached ) {
			return $cached;
		}

		if ( null === $this->form( $form_id ) ) {
			return $this->memo_set( 'payment', $form_id, true );
		}

		$ids     = $this->payment_action_ids();
		$payment = false;
		foreach ( $this->action_rows( $form_id ) as $config ) {
			if ( in_array( (string) $config['id'], $ids, true ) && $this->action_is_registered( (string) $config['id'] ) ) {
				$payment = true;
				break;
			}
		}

		if ( ! $payment && $this->action_is_registered( 'stripeelements' ) ) {
			foreach ( $this->fields( $form_id ) as $field ) {
				if ( isset( $field->type ) && in_array( (string) $field->type, $this->payment_field_types(), true ) ) {
					$payment = true;
					break;
				}
			}
		}

		return $this->memo_set( 'payment', $form_id, $payment );
	}

	/**
	 * Field types that carry a payment transport of their own.
	 *
	 * Only 'stri_el_cc' is source-verified (Stripe Elements 1.5.8). The other
	 * payment add-ons were not installed for inspection, so their field types
	 * are source-pending and must be added by a site that has verified them.
	 *
	 * @return string[]
	 */
	private function payment_field_types() {
		$types = array( 'stri_el_cc' );

		/**
		 * Filter the WS Form field types that take payment without an action row.
		 *
		 * @param string[] $types Verified field types.
		 */
		$filtered = apply_filters( 'gswp_wsf_payment_field_types', $types );

		return is_array( $filtered ) ? array_values( array_filter( array_map( 'strval', $filtered ) ) ) : $types;
	}

	/**
	 * What a form's account actions do to a WordPress account.
	 *
	 * SOURCE-PENDING: the User Management add-on was not installed for
	 * inspection, so no action id or feed meta is verified. This returns ''
	 * (no account effect) unless a site supplies the classification through
	 * the filter, or a future release verifies the add-on's bindings. The
	 * password-field heuristic below still scores credential-changing forms
	 * under their own action regardless.
	 *
	 * @param int|string $form_id Form id.
	 * @return string 'create', 'update', or ''.
	 */
	private function account_type( $form_id ) {
		$cached = $this->memo_get( 'account', $form_id );
		if ( null !== $cached ) {
			return $cached;
		}

		$type = '';

		/**
		 * Filter the WS Form action ids that create or update accounts.
		 *
		 * Source-pending: empty until the User Management add-on's bindings
		 * are verified against installed source.
		 *
		 * @param string[] $ids Account action ids.
		 */
		$account_ids = apply_filters( 'gswp_wsf_account_action_ids', array() );
		$account_ids = is_array( $account_ids ) ? array_map( 'strval', $account_ids ) : array();

		if ( ! empty( $account_ids ) ) {
			foreach ( $this->action_rows( $form_id ) as $config ) {
				if ( in_array( (string) $config['id'], $account_ids, true ) ) {
					// An account action whose create/update discriminator is
					// unverified fails to the stricter answer.
					$type = 'create';
					break;
				}
			}
		}

		/**
		 * Filter a WS Form form's account classification.
		 *
		 * The User Management binding is source-pending; a site that knows
		 * its forms can correct the answer without waiting for a release:
		 *
		 *     add_filter( 'gswp_wsf_account_type', function ( $type, $form_id ) {
		 *         return 7 === $form_id ? 'update' : $type;
		 *     }, 10, 2 );
		 *
		 * Returning anything other than 'create' or 'update' means "this
		 * form touches no account".
		 *
		 * @param string $type    Derived type: 'create', 'update', or ''.
		 * @param int    $form_id Form identifier.
		 */
		$filtered = apply_filters( 'gswp_wsf_account_type', $type, (int) $form_id );
		$type     = in_array( $filtered, array( 'create', 'update' ), true ) ? $filtered : '';

		return $this->memo_set( 'account', $form_id, $type );
	}

	/**
	 * Whether a form creates a WordPress account.
	 *
	 * @param int|string $form_id Form id.
	 * @return bool
	 */
	public function form_creates_account( $form_id ) {
		return 'create' === $this->account_type( $form_id );
	}

	/**
	 * Whether a form updates an existing WordPress account.
	 *
	 * @param int|string $form_id Form id.
	 * @return bool
	 */
	public function form_updates_account( $form_id ) {
		return 'update' === $this->account_type( $form_id );
	}

	/**
	 * Whether a form sets or changes a password.
	 *
	 * VERIFIED: 'password' is a WS Form field type
	 * (includes/class-ws-form-config.php). Read from the stored form
	 * definition, never the request.
	 *
	 * @param int|string $form_id Form id.
	 * @return bool
	 */
	public function form_changes_password( $form_id ) {
		$cached = $this->memo_get( 'password', $form_id );
		if ( null !== $cached ) {
			return $cached;
		}

		foreach ( $this->fields( $form_id ) as $field ) {
			if ( isset( $field->type ) && 'password' === $field->type ) {
				return $this->memo_set( 'password', $form_id, true );
			}
		}

		return $this->memo_set( 'password', $form_id, false );
	}

	/**
	 * {@inheritDoc}
	 *
	 * Fail closed on anything that moves money or creates an account. A
	 * contact form entry is not worth refusing, and neither is a signed-in
	 * user editing her own profile — WordPress has already authenticated her.
	 */
	public function form_is_strict( $form_id ) {
		return $this->form_has_payment( $form_id ) || $this->form_creates_account( $form_id );
	}

	/**
	 * The reCAPTCHA action a form's token is minted with and checked against.
	 *
	 * ONE resolver, called from both the injected field (which labels the
	 * token in the browser) and the validation path (which tells Google what
	 * to expect). See the Gravity Forms provider for why two resolvers are a
	 * defect, not a style choice.
	 *
	 * @param int|string $form_id Form id.
	 * @return string
	 */
	private function action_for( $form_id ) {
		if ( $this->form_has_payment( $form_id ) ) {
			return 'checkout';
		}
		if ( $this->form_creates_account( $form_id ) ) {
			return 'register';
		}
		if ( $this->form_changes_password( $form_id ) ) {
			return 'password_reset';
		}
		if ( $this->form_updates_account( $form_id ) ) {
			return 'account_update';
		}

		return 'submit';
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
		if ( $this->form_has_payment( $form_id ) ) {
			return 'checkout';
		}
		if ( $this->form_creates_account( $form_id ) ) {
			return 'wsf_register';
		}
		if ( $this->form_changes_password( $form_id ) ) {
			return 'wsf_password';
		}
		if ( $this->form_updates_account( $form_id ) ) {
			return 'wsf_account_update';
		}

		return 'wsf_submit';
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
	 * VERIFIED against includes/class-ws-form-config.php: a reCAPTCHA field
	 * carries meta recaptcha_recaptcha_type (v2_default | v2_invisible |
	 * v3_default, defaulting to the global option of the same name) and
	 * recaptcha_site_key (falling back to the global option). hCaptcha,
	 * Turnstile and CaptchaFox are challenge captchas with no score-only
	 * equivalent and report 'other'. A form we cannot read reports 'unknown',
	 * which never lets the UI claim WS Form's captcha is already off.
	 */
	public function native_captcha_state( $form_id ) {
		if ( null === $this->form( $form_id ) ) {
			return 'unknown';
		}

		$state = 'off';

		foreach ( $this->fields( $form_id ) as $field ) {
			$type = isset( $field->type ) ? (string) $field->type : '';

			if ( in_array( $type, array( 'hcaptcha', 'turnstile', 'captchafox' ), true ) ) {
				return 'other';
			}

			if ( 'recaptcha' !== $type ) {
				continue;
			}

			$variant = $this->field_meta( $field, 'recaptcha_recaptcha_type', '' );
			if ( '' === $variant && method_exists( 'WS_Form_Common', 'option_get' ) ) {
				$variant = (string) WS_Form_Common::option_get( 'recaptcha_recaptcha_type', 'v2_default' );
			}

			if ( 'v3_default' === $variant ) {
				$state = 'v3';
			} else {
				// v2_default / v2_invisible, or an unrecognised variant: a
				// challenge we have no score-only equivalent for.
				return 'v2';
			}
		}

		return $state;
	}

	/**
	 * A field meta value, tolerating object or array meta storage.
	 *
	 * @param object $field   Field.
	 * @param string $key     Meta key.
	 * @param string $default Default value.
	 * @return string
	 */
	private function field_meta( $field, $key, $default = '' ) {
		if ( method_exists( 'WS_Form_Common', 'get_object_meta_value' ) ) {
			$value = WS_Form_Common::get_object_meta_value( $field, $key, $default );

			return is_scalar( $value ) ? (string) $value : $default;
		}

		return $default;
	}

	/**
	 * {@inheritDoc}
	 *
	 * A form is ineligible when it runs a challenge we have no score-only
	 * equivalent for (a v2 checkbox, hCaptcha / Turnstile / CaptchaFox), or
	 * when its captcha state cannot be determined. A form running WS Form's
	 * own v3 reCAPTCHA IS eligible — replacing it is the whole point.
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
		 * Filter whether a WS Form form is internal (never publicly submitted).
		 *
		 * @param bool $internal Whether the form is internal.
		 * @param int  $form_id  Form identifier.
		 */
		return (bool) apply_filters( 'gswp_wsf_form_is_internal', $internal, (int) $form_id );
	}

	/**
	 * Per-form flags for the coverage report.
	 *
	 * @param int|string $form_id Form id.
	 * @return array<string,mixed>
	 */
	public function audit_notes( $form_id ) {
		$notes = array(
			'is_payment'              => $this->form_has_payment( $form_id ),
			'native_recaptcha_active' => 'v3' === $this->native_captcha_state( $form_id ),
			'user_management_verified' => false,
			'changes_password'        => $this->form_changes_password( $form_id ),
		);

		/**
		 * Filter the per-form coverage flags reported for a WS Form form.
		 *
		 * @param array $notes   Flags.
		 * @param int   $form_id Form id.
		 */
		return (array) apply_filters( 'gswp_wsf_audit_notes', $notes, (int) $form_id );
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

		// Injection. VERIFIED against core/class-ws-form-form.php L801:
		// apply_filters('wsf_submit_hidden_fields', array(), $form_object);
		// rows {name, value, type, id?, attributes?} are rendered as DOM
		// hidden inputs at post time by form_add_hidden_input().
		add_filter( 'wsf_submit_hidden_fields', array( $this, 'inject_hidden_fields' ), 10, 2 );

		// Scoring + strict refusal. VERIFIED against core/class-ws-form-submit.php
		// L2554: apply_filters('wsf_submit_validate', $error_validation_actions,
		// $post_mode, $submit), fired for every post mode after field validation.
		add_filter( 'wsf_submit_validate', array( $this, 'validate_submission' ), 10, 3 );

		// Non-payment spam filing. VERIFIED L2563:
		// apply_filters('wsf_submit_spam_check', $spam_level, $form_object, $submit),
		// fired only for submit/save with zero validation errors. Returning
		// >= the form's spam_threshold (default 50) files status='spam'.
		add_filter( 'wsf_submit_spam_check', array( $this, 'spam_check' ), 10, 3 );

		// Payment action gate (backstop). VERIFIED core/class-ws-form-action.php
		// L120: apply_filters('wsf_action_post_do', true, $form, $submit,
		// $row_id_filter, $database_only, $config).
		add_filter( 'wsf_action_post_do', array( $this, 'gate_payment_actions' ), 10, 6 );

		// Bind an admitted init-pass verdict to the PaymentIntent the Stripe
		// add-on creates. VERIFIED: the add-on returns a JS trigger
		// action_stripeelements_confirm_card_payment {client_secret} in the
		// action return array, delivered to wsf_actions_post_complete before
		// api-submit.php's own callback at priority 10.
		add_action( 'wsf_actions_post_complete', array( $this, 'bind_payment_intent' ), 5, 1 );

		// Annotate a captured payment / note a spam filing. VERIFIED
		// api/class-ws-form-api-submit.php L208:
		// do_action('wsf_submit_post_complete', $submit).
		add_action( 'wsf_submit_post_complete', array( $this, 'on_submit_complete' ), 10, 1 );

		// Client coordination. WS Form builds its FormData synchronously inside
		// form_post(), so the shared footer bootstrap cannot fill the token in
		// time on its own — see assets/js/gswp-ws-form.js for the mechanism.
		add_action( 'wp_enqueue_scripts', array( $this, 'register_client' ) );
		add_action( 'wp_print_footer_scripts', array( $this, 'print_client_data' ), 19 );
	}

	/**
	 * Register (not enqueue) the client coordinator.
	 *
	 * Registration is unconditional and cheap; the enqueue happens in
	 * inject_hidden_fields(), so the script only loads on a page that actually
	 * rendered a WS Form form we cover.
	 */
	public function register_client() {
		GSWP_Recaptcha_Loader::ensure_registered();

		wp_register_script(
			'gswp-ws-form',
			GSWP_PLUGIN_URL . 'assets/js/gswp-ws-form.js',
			array( 'jquery', GSWP_Recaptcha_Loader::HANDLE ),
			GSWP_VERSION,
			true
		);
	}

	/**
	 * Print the per-form client map for the forms rendered on this page.
	 *
	 * The wire action name has to come from the server: it is derived from the
	 * stored form definition, and a client that could choose it would choose
	 * whichever action the site's thresholds are loosest for.
	 */
	public function print_client_data() {
		if ( empty( $this->rendered ) ) {
			return;
		}

		$data = array(
			'tokenName'  => self::TOKEN_FIELD,
			'spentName'  => self::SPENT_FIELD,
			'forms'      => $this->rendered,
		);

		printf(
			"<script>window.gswpWsFormData = %s;</script>\n",
			wp_json_encode( $data ) // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- JSON-encoded, no HTML.
		);
	}

	/**
	 * Declare the hidden token + spent fields for a form.
	 *
	 * @param array  $fields      Hidden field rows.
	 * @param object $form_object Form being rendered.
	 * @return array
	 */
	public function inject_hidden_fields( $fields, $form_object ) {
		if ( ! is_array( $fields ) || ! is_object( $form_object ) || empty( $form_object->id ) ) {
			return $fields;
		}

		$form_id = (int) $form_object->id;
		if ( ! GSWP_Recaptcha_Loader::will_load() || ! $this->form_is_eligible( $form_id ) ) {
			return $fields;
		}

		// Shares the page's single loader and the footer bootstrap, which
		// fills the token input at wsf-{mode}-before-ajax and refreshes the
		// cached token before expiry.
		GSWP_Recaptcha_Loader::enqueue();

		$this->record_injection( $form_id );

		$action = $this->action_for( $form_id );

		// Hand the coordinator the forms on this page and their wire actions.
		$this->rendered[ $form_id ] = $action;
		wp_enqueue_script( 'gswp-ws-form' );

		$fields[] = array(
			'name'       => self::TOKEN_FIELD,
			'value'      => '',
			'type'       => 'string',
			'attributes' => sprintf(
				'class="g-recaptcha-response" data-recaptcha-action="%s" data-gswp-spent-field="%s"',
				esc_attr( $action ),
				esc_attr( self::SPENT_FIELD )
			),
		);
		$fields[] = array(
			'name'  => self::SPENT_FIELD,
			'value' => '',
			'type'  => 'string',
		);

		return $fields;
	}

	/**
	 * Score a submission and refuse a strict form that fails.
	 *
	 * Non-payment verdicts are stashed for spam_check(); a strict refusal is
	 * returned as a {action:'message'} validation action, which makes WS Form
	 * run no actions and show the neutral message (VERIFIED:
	 * api_validation_error_process() short-circuits the action run).
	 *
	 * @param array  $errors    Validation actions so far.
	 * @param string $post_mode submit|save|action.
	 * @param object $submit    WS_Form_Submit.
	 * @return array
	 */
	public function validate_submission( $errors, $post_mode, $submit ) {
		if ( ! is_array( $errors ) || ! is_object( $submit ) || empty( $submit->form_id ) ) {
			return $errors;
		}

		// A native validation failure already owns this submission. Do not
		// consume a token on a request that will not run actions.
		if ( ! empty( $errors ) ) {
			return $errors;
		}

		// Admin row-action re-runs are not visitor submissions.
		if ( 'action' === $post_mode ) {
			return $errors;
		}

		// An admin preview is authenticated testing, not a visitor submission.
		if ( ! empty( $submit->preview ) ) {
			return $errors;
		}

		$form_id = (int) $submit->form_id;
		if ( ! $this->form_is_eligible( $form_id ) ) {
			return $errors;
		}

		$stripe_mode = $this->query_var( 'wsf_stripe_elements_mode' );

		// Save & Continue: a plain save writes a draft and runs no submit
		// actions. Never block it, never score it.
		//
		// The discriminator is the SAME one the Stripe add-on uses. Its
		// actions_post_save() (stripe.php L324-330) returns the action list
		// untouched when wsf_stripe_elements_mode is empty, and otherwise
		// strips everything but the database action and appends its own. So
		// an empty mode on a save provably runs no payment action, and a
		// non-empty mode provably does — including the case where the mode
		// input still holds 'init' from an earlier failed attempt, because
		// then WS Form really is about to create another PaymentIntent.
		if ( 'save' === $post_mode && '' === $stripe_mode ) {
			return $errors;
		}

		if ( $this->form_has_payment( $form_id ) ) {
			if ( 'success' === $stripe_mode ) {
				$this->payment_pass2( $form_id, $submit );

				return $errors;
			}

			return $this->judge_strict( $form_id, $submit, $errors, true );
		}

		if ( $this->form_creates_account( $form_id ) ) {
			return $this->judge_strict( $form_id, $submit, $errors, false );
		}

		$this->judge_soft( $form_id, $submit );

		return $errors;
	}

	/**
	 * Read a WS Form query var through its own accessor.
	 *
	 * @param string $key Var name.
	 * @return string
	 */
	private function query_var( $key ) {
		if ( method_exists( 'WS_Form_Common', 'get_query_var_nonce' ) ) {
			$value = WS_Form_Common::get_query_var_nonce( $key, '' );

			return is_scalar( $value ) ? (string) $value : '';
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- WS Form verifies its own request nonce.
		return isset( $_POST[ $key ] ) && is_scalar( $_POST[ $key ] ) ? sanitize_text_field( wp_unslash( $_POST[ $key ] ) ) : '';
	}

	/**
	 * The submitted token, read from $_POST.
	 *
	 * @return string
	 */
	private function submitted_token() {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- WS Form verifies its own nonce; the token rides the AJAX FormData body PHP put in $_POST.
		return isset( $_POST[ self::TOKEN_FIELD ] ) ? sanitize_text_field( wp_unslash( $_POST[ self::TOKEN_FIELD ] ) ) : '';
	}

	/**
	 * The spent-token companion value.
	 *
	 * @return string
	 */
	private function submitted_spent() {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		return isset( $_POST[ self::SPENT_FIELD ] ) ? sanitize_text_field( wp_unslash( $_POST[ self::SPENT_FIELD ] ) ) : '';
	}

	/**
	 * Judge a strict form (payment init pass, or account creation).
	 *
	 * @param int    $form_id   Form id.
	 * @param object $submit    Submission.
	 * @param array  $errors    Validation actions so far.
	 * @param bool   $payment   Whether this is a payment form.
	 * @return array Validation actions (a refusal appends a message action).
	 */
	private function judge_strict( $form_id, $submit, $errors, $payment ) {
		$token = $this->submitted_token();

		if ( '' === $token ) {
			if ( $this->form_is_internal( $form_id ) ) {
				return $errors;
			}

			if ( 0 === $this->last_injection( $form_id ) ) {
				$this->log_error(
					sprintf(
						'COVERAGE GAP: WS Form #%d (%s) was submitted with no reCAPTCHA token and this plugin has no record of ever injecting one into it. The submission was allowed through unscored. Check that the form renders our token field.',
						$form_id,
						$payment ? 'payment' : 'account'
					)
				);
				do_action( 'gswp_form_coverage_gap', $this->id(), $form_id );

				return $errors;
			}

			return $this->refuse( $form_id, $errors, 'missing token', __( 'We could not verify this submission. Please refresh the page and try again.', 'google-security-for-wordpress' ) );
		}

		// A re-post after a failed init pass may carry a fresh token; the
		// companion field still names the token that was refused. Replay the
		// refusal rather than giving the attempt a second roll.
		$spent = $this->submitted_spent();
		if ( '' !== $spent && $spent !== $token ) {
			$replayed = $this->replay_failed_verdict( $form_id, $spent );
			if ( null !== $replayed ) {
				return $this->refuse( $form_id, $errors, 'replayed refusal', $replayed );
			}
		}

		// A failed verdict held for this exact token (a same-token re-post).
		$held = $this->redeem_failed_verdict( $form_id, $token );
		if ( null !== $held ) {
			return $this->refuse( $form_id, $errors, 'replayed refusal', $held );
		}

		$event_extra = $payment ? $this->payment_context( $form_id, $submit ) : array();
		$context     = $this->context_for( $form_id );
		$result      = $this->verifier->verify_token( $context, $this->accepted_actions( $form_id ), $event_extra, null, $token );

		$name = $this->verifier->get_last_assessment_name();
		if ( '' !== $name ) {
			$this->pending_assessment[ $form_id ] = $name;
		}

		if ( is_wp_error( $result ) ) {
			$code    = $result->get_error_code();
			$message = wp_strip_all_tags( $result->get_error_message() );

			// An action mismatch is a plugin or caching fault, never evidence
			// about the visitor. Google's actual score is still applied.
			if ( 'recaptcha_action_mismatch' === $code ) {
				$score     = $this->verifier->get_last_score();
				$threshold = floatval( get_option( 'gswp_threshold_' . $context, '0.5' ) );

				if ( null !== $score && $score < $threshold && ! $this->verifier->fraud_verdict_admits_low_score() ) {
					$this->remember_failed_verdict( $form_id, $token, $message );

					return $this->refuse( $form_id, $errors, 'low score', $message );
				}

				$this->log_error(
					sprintf(
						'WS Form #%d submitted a token whose action was "%s" but this form expects "%s". Admitted and flagged unverified. This is a plugin or caching fault, not a spam signal.',
						$form_id,
						$this->verifier->get_last_token_action(),
						implode( '" or "', $this->accepted_actions( $form_id ) )
					)
				);

				if ( $payment ) {
					$this->admit_payment_pass1( $form_id, $submit );
				}

				return $errors;
			}

			$this->remember_failed_verdict( $form_id, $token, $message );

			return $this->refuse( $form_id, $errors, $code, $message );
		}

		// Transaction Defense verdict: the block on a high-risk payment the
		// score admitted. A cleared fraud verdict already outranks a low
		// score inside verify_token().
		if ( $payment ) {
			$risk = $this->verifier->get_last_fraud_risk();
			if ( null !== $risk && '1' === get_option( 'gswp_txn_block', '0' ) ) {
				$threshold = floatval( get_option( 'gswp_threshold_txn', '0.8' ) );
				if ( $risk >= $threshold ) {
					do_action(
						'gswp_checkout_blocked',
						$risk,
						$threshold,
						array(
							'source'     => 'ws-form',
							'assessment' => $name,
							'form_id'    => $form_id,
						)
					);

					$message = __( 'This transaction was flagged as high risk and cannot be completed. Please contact us if you believe this is a mistake.', 'google-security-for-wordpress' );
					$this->remember_failed_verdict( $form_id, $token, $message );

					return $this->refuse( $form_id, $errors, 'transaction risk', $message );
				}
			}

			$this->admit_payment_pass1( $form_id, $submit );
		}

		return $errors;
	}

	/**
	 * Judge a non-strict form, stashing a spam verdict for spam_check().
	 *
	 * @param int    $form_id Form id.
	 * @param object $submit  Submission.
	 */
	private function judge_soft( $form_id, $submit ) {
		unset( $this->spam_verdicts[ $form_id ] );

		$token = $this->submitted_token();

		if ( '' === $token ) {
			if ( $this->form_is_internal( $form_id ) ) {
				return;
			}

			if ( 0 === $this->last_injection( $form_id ) ) {
				$this->log_error(
					sprintf(
						'COVERAGE GAP: WS Form #%d was submitted with no reCAPTCHA token and this plugin has no record of ever injecting one into it. The submission was allowed through unscored. Check that the form renders our token field.',
						$form_id
					)
				);
				do_action( 'gswp_form_coverage_gap', $this->id(), $form_id );

				return;
			}

			$this->stash_spam( $form_id, 'missing token', __( 'Anti-spam verification token is missing.', 'google-security-for-wordpress' ), '' );

			return;
		}

		$context = $this->context_for( $form_id );
		$result  = $this->verifier->verify_token( $context, $this->accepted_actions( $form_id ), array(), null, $token );

		if ( is_wp_error( $result ) ) {
			$code = $result->get_error_code();

			if ( 'recaptcha_action_mismatch' === $code ) {
				$score     = $this->verifier->get_last_score();
				$threshold = floatval( get_option( 'gswp_threshold_' . $context, '0.5' ) );

				if ( null !== $score && $score < $threshold && ! $this->verifier->fraud_verdict_admits_low_score() ) {
					$this->stash_spam( $form_id, 'low score', $result->get_error_message(), (string) $score );

					return;
				}

				$this->log_error(
					sprintf(
						'WS Form #%d submitted a token whose action was "%s" but this form expects "%s". Admitted and flagged unverified. This is a plugin or caching fault, not a spam signal.',
						$form_id,
						$this->verifier->get_last_token_action(),
						implode( '" or "', $this->accepted_actions( $form_id ) )
					)
				);

				return;
			}

			$this->stash_spam( $form_id, $code, $result->get_error_message(), '' );
		}
	}

	/**
	 * Stash a non-payment spam verdict for the spam_check filter.
	 *
	 * @param int    $form_id Form id.
	 * @param string $reason  Short cause.
	 * @param string $detail  Detail (logged / noted).
	 * @param string $score   Google score, when known.
	 */
	private function stash_spam( $form_id, $reason, $detail, $score ) {
		$this->spam_verdicts[ $form_id ] = array(
			'reason' => (string) $reason,
			'detail' => (string) $detail,
			'score'  => (string) $score,
		);

		$this->record_rejection( $form_id, $reason );
	}

	/**
	 * Apply a stashed spam verdict through WS Form's native channel.
	 *
	 * Returning >= the form's spam_threshold (default 50) makes the database
	 * action write status='spam' and skips every other action, while the
	 * response stays success-shaped. The real score is recorded in a system
	 * note on completion (on_submit_complete).
	 *
	 * @param int    $spam_level  Current spam level.
	 * @param object $form_object Form.
	 * @param object $submit      Submission.
	 * @return int
	 */
	public function spam_check( $spam_level, $form_object, $submit ) {
		if ( ! is_object( $submit ) || empty( $submit->form_id ) ) {
			return $spam_level;
		}

		$form_id = (int) $submit->form_id;
		if ( ! isset( $this->spam_verdicts[ $form_id ] ) ) {
			return $spam_level;
		}

		// A payment form is never filed as spam; its verdict is handled in
		// judge_strict(). Defensive: judge_soft() never runs for one.
		if ( $this->form_has_payment( $form_id ) ) {
			return $spam_level;
		}

		$max = defined( 'WS_FORM_SPAM_LEVEL_MAX' ) ? (int) WS_FORM_SPAM_LEVEL_MAX : 100;

		return max( (int) $spam_level, $max );
	}

	/**
	 * Refuse a strict submission neutrally, before any action runs.
	 *
	 * Appends a {action:'message'} validation action. WS Form then runs NO
	 * actions — no database record, no PaymentIntent — and shows the message.
	 * The submission is never filed as spam: a payment is never told it
	 * looks like spam.
	 *
	 * @param int    $form_id Form id.
	 * @param array  $errors  Validation actions so far.
	 * @param string $reason  Short cause for the report.
	 * @param string $message Customer-facing message.
	 * @return array
	 */
	private function refuse( $form_id, $errors, $reason, $message ) {
		$this->refused[ $form_id ] = true;

		$this->record_rejection( $form_id, $reason );

		$this->log(
			sprintf(
				'WS Form #%d refused (%s); no actions ran. %s',
				$form_id,
				$reason,
				wp_strip_all_tags( (string) $message )
			)
		);

		$errors[] = array(
			'action'  => 'message',
			'message' => (string) $message,
		);

		return $errors;
	}

	/**
	 * Backstop gate: skip payment actions for a form refused this request.
	 *
	 * A strict refusal already stops the action run via validation errors;
	 * this guards any future path where an action could still fire.
	 *
	 * @param bool   $do             Whether to run the action.
	 * @param object $form           Form.
	 * @param object $submit         Submission.
	 * @param int    $row_id_filter  Row id filter.
	 * @param bool   $database_only  Database-only run.
	 * @param array  $config         Action config.
	 * @return bool
	 */
	public function gate_payment_actions( $do, $form, $submit, $row_id_filter, $database_only, $config ) {
		if ( ! $do || ! is_object( $submit ) || empty( $submit->form_id ) || ! is_array( $config ) ) {
			return $do;
		}

		$form_id = (int) $submit->form_id;
		if ( empty( $this->refused[ $form_id ] ) ) {
			return $do;
		}

		$id = isset( $config['id'] ) ? (string) $config['id'] : '';

		return in_array( $id, $this->payment_action_ids(), true ) ? false : $do;
	}

	/**
	 * Record an admitted init pass, bound to the submit hash.
	 *
	 * @param int    $form_id Form id.
	 * @param object $submit  Submission.
	 */
	private function admit_payment_pass1( $form_id, $submit ) {
		$hash = isset( $submit->hash ) ? (string) $submit->hash : '';

		$this->pending_pass1[ $form_id ] = $hash;

		if ( '' !== $hash ) {
			set_transient(
				$this->hash_key( $hash ),
				array(
					'form'       => (int) $form_id,
					'ok'         => true,
					'assessment' => isset( $this->pending_assessment[ $form_id ] ) ? (string) $this->pending_assessment[ $form_id ] : '',
				),
				self::BINDING_TTL
			);
		}
	}

	/**
	 * Bind an admitted init-pass verdict to the PaymentIntent Stripe created.
	 *
	 * Reads the client_secret JS trigger from the action return array. The
	 * PI id is the client_secret prefix before '_secret'.
	 *
	 * @param array $return_array_full {logs, errors, js}.
	 */
	public function bind_payment_intent( $return_array_full ) {
		if ( ! is_array( $return_array_full ) || empty( $this->pending_pass1 ) || empty( $return_array_full['js'] ) || ! is_array( $return_array_full['js'] ) ) {
			return;
		}

		foreach ( $return_array_full['js'] as $js ) {
			if ( ! is_array( $js ) || ! isset( $js['action'], $js['event'], $js['params'] ) ) {
				continue;
			}
			if ( 'trigger' !== $js['action'] || 0 !== strpos( (string) $js['event'], 'action_stripeelements_' ) ) {
				continue;
			}
			$client_secret = isset( $js['params']['client_secret'] ) ? (string) $js['params']['client_secret'] : '';
			if ( '' === $client_secret || false === strpos( $client_secret, '_secret' ) ) {
				continue;
			}

			$pi_id = substr( $client_secret, 0, strpos( $client_secret, '_secret' ) );

			foreach ( $this->pending_pass1 as $form_id => $hash ) {
				set_transient(
					$this->pi_key( $pi_id ),
					array(
						'form'       => (int) $form_id,
						'ok'         => true,
						'assessment' => isset( $this->pending_assessment[ $form_id ] ) ? (string) $this->pending_assessment[ $form_id ] : '',
					),
					self::BINDING_TTL
				);
			}
		}
	}

	/**
	 * Success pass: admit a captured payment, redeeming the init verdict.
	 *
	 * The card was captured client-side between the passes, and the Stripe
	 * add-on itself re-fetches the PI and requires status 'succeeded'. A
	 * missing binding must ADMIT, never refuse: refusing would strand a
	 * captured payment. No charge is refused at this stage.
	 *
	 * @param int    $form_id Form id.
	 * @param object $submit  Submission.
	 */
	private function payment_pass2( $form_id, $submit ) {
		$hash     = isset( $submit->hash ) ? (string) $submit->hash : '';
		$binding  = '' !== $hash ? $this->redeem_binding( $this->hash_key( $hash ), $form_id ) : null;

		// Cross-check against the PI id the request carries, when present.
		$pi_id = $this->submitted_pi_id();
		if ( null === $binding && '' !== $pi_id ) {
			$binding = $this->redeem_binding( $this->pi_key( $pi_id ), $form_id );
			if ( null !== $binding ) {
				// Redeeming that key proves we minted it from the add-on's own
				// client_secret during the init pass.
				$this->verified_pi[ $form_id ] = $pi_id;
			}
		} elseif ( null !== $binding && '' !== $pi_id ) {
			// The hash route consumed its own transient; peek at the PI one
			// without consuming it so a later re-post can still be admitted.
			$pi_binding = get_transient( $this->pi_key( $pi_id ) );
			if ( is_array( $pi_binding ) && isset( $pi_binding['form'] ) && (int) $pi_binding['form'] === $form_id ) {
				$this->verified_pi[ $form_id ] = $pi_id;
			}
		}

		if ( null === $binding ) {
			$this->log(
				sprintf(
					'WS Form #%d success pass carried no held init verdict (expired or never bound). Admitted: the payment was already captured client-side and the Stripe add-on verifies the PI succeeded. No charge is refused at this stage.',
					$form_id
				)
			);

			return;
		}

		if ( '' !== (string) $binding['assessment'] ) {
			$this->pending_assessment[ $form_id ] = (string) $binding['assessment'];
		}
	}

	/**
	 * The PaymentIntent id from the success-pass JSON, if any.
	 *
	 * @return string
	 */
	private function submitted_pi_id() {
		$json = $this->query_var( 'wsf_stripe_elements_json' );
		if ( '' === $json ) {
			return '';
		}

		$decoded = json_decode( $json, true );

		return is_array( $decoded ) && isset( $decoded['id'] ) ? (string) $decoded['id'] : '';
	}

	/**
	 * Annotate a captured payment, and note a spam filing.
	 *
	 * @param object $submit Submission.
	 */
	public function on_submit_complete( $submit ) {
		if ( ! is_object( $submit ) || empty( $submit->form_id ) ) {
			return;
		}

		$form_id = (int) $submit->form_id;

		// Record the real score behind a spam filing as a system note.
		if ( isset( $submit->status ) && 'spam' === $submit->status && isset( $this->spam_verdicts[ $form_id ] ) && ! empty( $submit->id ) && function_exists( 'wsf_submit_note_add' ) ) {
			$verdict = $this->spam_verdicts[ $form_id ];
			wsf_submit_note_add(
				(int) $submit->id,
				sprintf(
					/* translators: 1: rejection cause, 2: Google score. */
					__( 'Google Security for WordPress: filed as spam (%1$s). reCAPTCHA score: %2$s.', 'google-security-for-wordpress' ),
					$verdict['reason'],
					'' !== $verdict['score'] ? $verdict['score'] : __( 'unavailable', 'google-security-for-wordpress' )
				),
				array(),
				0,
				'Google Security for WordPress'
			);
		}

		if ( ! $this->form_has_payment( $form_id ) || ! empty( $this->annotated[ $form_id ] ) ) {
			return;
		}

		$meta   = isset( $submit->meta ) && is_array( $submit->meta ) ? $submit->meta : array();
		$status = isset( $meta['ecommerce_status'] ) ? (string) $meta['ecommerce_status'] : '';
		$txn    = isset( $meta['ecommerce_transaction_id'] ) ? (string) $meta['ecommerce_transaction_id'] : '';

		// 'completed' = one-time / setup intent; 'active' = subscription.
		if ( ! in_array( $status, array( 'completed', 'active' ), true ) || '' === $txn ) {
			return;
		}

		// Both meta values above are seeded from CLIENT query vars in
		// setup_from_post() (submit.php L2670/L2676) and only overwritten by the
		// Stripe add-on when its action actually ran and Stripe reported the
		// intent 'succeeded' (stripe.php L674-708). A request that skipped the
		// action — spam-filed, halted, or a form whose payment add-on is gone —
		// therefore still carries whatever the visitor posted. Annotating that
		// would teach Google's fraud model from a fabricated capture.
		//
		// So require the transaction id to be the PaymentIntent WE bound from
		// the add-on's own server-generated client_secret during the init pass.
		//
		// Subscriptions deliberately fall through here: stripe.php L1402 sets
		// ecommerce_transaction_id to the SUBSCRIPTION id, which is not the PI
		// we bound. Skipping their annotation loses a training signal; guessing
		// a mapping between the two would risk a false one.
		if ( ! isset( $this->verified_pi[ $form_id ] ) || $txn !== $this->verified_pi[ $form_id ] ) {
			$this->log(
				sprintf(
					'WS Form #%d reported ecommerce_status "%s" for transaction %s, which this plugin did not bind during an admitted init pass. PAYMENT_CAPTURE annotation skipped.',
					$form_id,
					$status,
					$txn
				)
			);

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
	 * WS Form's e-commerce cart total is in MAJOR units (the Stripe add-on
	 * multiplies by 100 to get cents — VERIFIED payment_intent() L568), so the
	 * value is used directly, unlike CF7's minor-unit tag amount. Google's
	 * fraud model needs a billing region code and postal code; without a
	 * site-supplied billing mapping this returns empty and GSWP_Verifier
	 * degrades to a plain score rather than sending a partial object the API
	 * rejects.
	 *
	 * @param int    $form_id Form id.
	 * @param object $submit  Submission.
	 * @return array Event extras, or empty.
	 */
	private function payment_context( $form_id, $submit ) {
		if ( 'enterprise' !== get_option( 'gswp_key_type', 'classic' ) ) {
			return array();
		}
		if ( '1' !== get_option( 'gswp_txn_defense', '0' ) ) {
			return array();
		}

		$field = $this->stripe_field( $form_id );
		if ( null === $field ) {
			return array();
		}

		// The amount is resolved EXACTLY as the add-on resolves it (stripe.php
		// get_amount() L490-509): parse the field's transaction_amount meta,
		// then switch on the result. Empty or '#ecommerce_cart_total' means the
		// posted cart total; anything else IS the amount. Reading the cart
		// first and falling back to the meta only when the cart is zero — which
		// is what this method used to do — reports a different value to Google
		// than the one Stripe charges on every form with a fixed amount.
		$raw = $this->field_meta( $field, 'action_stripeelements_transaction_amount', '' );
		if ( method_exists( 'WS_Form_Common', 'parse_variables_process' ) ) {
			$raw = (string) WS_Form_Common::parse_variables_process( $raw );
		}

		if ( '' === $raw || '#ecommerce_cart_total' === $raw ) {
			$cart   = $this->query_var_array( 'wsf_ecommerce_cart' );
			$amount = isset( $cart['total'] ) ? floatval( $cart['total'] ) : 0.0;
		} else {
			$amount = floatval( $raw );
		}

		$currency      = 'USD';
		$meta_currency = $this->field_meta( $field, 'action_stripeelements_transaction_currency', '' );
		if ( '' !== $meta_currency ) {
			$currency = strtoupper( $meta_currency );
		} elseif ( method_exists( 'WS_Form_Common', 'option_get' ) ) {
			$currency = strtoupper( (string) WS_Form_Common::option_get( 'currency', 'USD' ) );
		}

		if ( $amount <= 0 ) {
			return array();
		}

		/**
		 * Supply a billing address for a WS Form Stripe payment.
		 *
		 * Expected keys: regionCode, postalCode, and optionally recipient,
		 * locality, administrativeArea, address (array of lines).
		 *
		 * @param array  $billing Billing address components.
		 * @param int    $form_id Form id.
		 * @param object $submit  Submission.
		 */
		$billing = (array) apply_filters( 'gswp_wsf_billing_address', array(), (int) $form_id, $submit );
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
			'value'          => $amount,
			'billingAddress' => $billing,
		);

		$email = $this->submitted_email( $form_id );
		if ( '' !== $email ) {
			$transaction['user'] = array( 'email' => $email );
		}

		return array(
			'transactionData' => $transaction,
			'fraudPrevention' => 'ENABLED',
		);
	}

	/**
	 * Read an array query var through WS Form's accessor.
	 *
	 * @param string $key Var name.
	 * @return array
	 */
	private function query_var_array( $key ) {
		if ( method_exists( 'WS_Form_Common', 'get_query_var_nonce' ) ) {
			$value = WS_Form_Common::get_query_var_nonce( $key, array() );

			return is_array( $value ) ? $value : array();
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		return isset( $_POST[ $key ] ) && is_array( $_POST[ $key ] ) ? wp_unslash( $_POST[ $key ] ) : array();
	}

	/**
	 * The Stripe card field carrying the payment transport, or null.
	 *
	 * The card field is preferred over the submit button: the amount and
	 * currency meta the add-on reads live on the card field's own config
	 * (stripe.php get_amount() / payment_intent()), and the button's mask
	 * carries none of them.
	 *
	 * @param int|string $form_id Form id.
	 * @return object|null
	 */
	private function stripe_field( $form_id ) {
		$fields   = $this->fields( $form_id );
		$types    = $this->payment_field_types();
		$fallback = null;

		foreach ( $fields as $field ) {
			if ( ! isset( $field->type ) ) {
				continue;
			}
			if ( in_array( (string) $field->type, $types, true ) ) {
				return $field;
			}
			if ( null === $fallback && 'stri_el_checkout' === (string) $field->type ) {
				$fallback = $field;
			}
		}

		return $fallback;
	}

	/**
	 * The first submitted email field value, for the fraud model.
	 *
	 * VERIFIED: field POST names are WS_FORM_FIELD_PREFIX . id ('field_{id}').
	 *
	 * @param int|string $form_id Form id.
	 * @return string
	 */
	private function submitted_email( $form_id ) {
		foreach ( $this->fields( $form_id ) as $field ) {
			if ( ! isset( $field->type ) || 'email' !== $field->type || empty( $field->id ) ) {
				continue;
			}
			// phpcs:ignore WordPress.Security.NonceVerification.Missing
			$value = isset( $_POST[ 'field_' . (int) $field->id ] ) ? sanitize_email( wp_unslash( $_POST[ 'field_' . (int) $field->id ] ) ) : '';
			if ( is_string( $value ) && '' !== $value ) {
				return $value;
			}
		}

		return '';
	}

	/**
	 * Transient key for a token's failed init-pass verdict.
	 *
	 * @param string $token Token.
	 * @return string
	 */
	private function precheck_key( $token ) {
		return self::PRECHECK_PREFIX . substr( hash( 'sha256', (string) $token ), 0, 32 );
	}

	/**
	 * Transient key binding a verdict to a submit hash.
	 *
	 * @param string $hash Submit hash.
	 * @return string
	 */
	private function hash_key( $hash ) {
		return self::HASH_PREFIX . substr( hash( 'sha256', (string) $hash ), 0, 32 );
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
	 * Keep a FAILED init-pass verdict for the token it refused.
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
	 * request fail the way its own earlier attempt already failed. Omitting
	 * or forging it falls through to ordinary scoring.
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
					'WS Form #%d: a re-post after a failed init pass carried a fresh token; replayed the earlier refusal without assessing it.',
					$form_id
				)
			);
		}

		return $message;
	}

	/**
	 * Redeem an admitted init-pass verdict binding. Single use.
	 *
	 * @param string $key     Transient key.
	 * @param int    $form_id Form id.
	 * @return array{ok:bool,assessment:string}|null
	 */
	private function redeem_binding( $key, $form_id ) {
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
			'account'  => $this->account_type( $form_id ),
			'password' => $this->form_changes_password( $form_id ),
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