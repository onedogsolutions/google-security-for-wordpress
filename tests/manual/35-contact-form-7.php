<?php
// GSWP manual test 35 — Contact Form 7 provider, exercised through the REAL
// verifier and the REAL Contact Form 7 submission pipeline (WPCF7_ContactForm::
// submit() → WPCF7_Submission::proceed()), with only Google's and Stripe's HTTP
// responses stubbed.
//
// Run with: wp eval-file tests/manual/35-contact-form-7.php
// or paste into the One Dog Test MCP PHP-execution tool. Self-cleaning: it
// creates three throwaway forms, temporarily configures CF7's built-in Stripe
// service with dummy test keys (restored afterwards), runs every scenario, then
// deletes the forms and restores every option it touched. Nothing reaches
// Google or Stripe.
//
// Written for v2.32.0 (Phase 64). The CF7-specific facts this asserts on, each
// read from installed CF7 6.2.6 source before the provider was written:
//
//  1. setup_posted_data() STRIPS underscore-prefixed keys, so the token travels
//     in $_POST['_gswp_recaptcha_token'] and never pollutes a mail tag.
//  2. A non-payment form is judged in wpcf7_spam (priority 8): low score files
//     it as spam through add_spam_log — the visitor sees CF7's spam message.
//  3. A Stripe payment is judged in wpcf7_before_send_mail (priority 5, before
//     Stripe creates the PaymentIntent at 10). A refusal sets $abort and a
//     NEUTRAL response (status 'aborted', never 'spam') and removes Stripe's
//     action so NO PaymentIntent is created.
//  4. The charge happens client-side BETWEEN the two passes, so Pass 2 must
//     ADMIT a captured payment, redeeming the Pass 1 verdict bound to the PI id.
//
// Per the Phase 57 lesson: assert on what crosses the wire — the assessment
// request body actually sent, the number of Google calls and Stripe
// create_payment_intent calls, the status CF7 actually returned — not on the
// presence of the code meant to produce them.

$t    = function ( $label, $ok, $d = '' ) {
	printf( "%s  %s%s\n", $ok ? 'PASS' : 'FAIL', $label, '' !== $d ? " [{$d}]" : '' );
};
$fail = 0;
$chk  = function ( $label, $ok, $d = '' ) use ( $t, &$fail ) {
	$t( $label, $ok );
	if ( ! $ok ) {
		$fail++;
	}
};

// --- Preflight ---------------------------------------------------------------
if ( ! defined( 'WPCF7_VERSION' ) || ! class_exists( 'WPCF7_ContactForm' ) ) {
	echo "SKIP: Contact Form 7 is not active.\n";
	return;
}
if ( 'enterprise' !== get_option( 'gswp_key_type', 'classic' ) || ! GSWP_Recaptcha_Loader::will_load() ) {
	echo "SKIP: needs an Enterprise key configured (the assessment path is what is exercised).\n";
	return;
}

$saved = array();
foreach ( array( 'gswp_txn_defense', 'gswp_txn_block', 'gswp_threshold_cf7_submit', 'gswp_threshold_checkout', 'gswp_threshold_txn', GSWP_Provider_Contact_Form_7::INJECTION_OPTION, GSWP_Provider_Contact_Form_7::REJECTION_OPTION, GSWP_Provider_Contact_Form_7::INTERNAL_OPTION ) as $opt ) {
	$saved[ $opt ] = get_option( $opt, null );
}
update_option( 'gswp_txn_defense', '1' );
update_option( 'gswp_txn_block', '0' );
update_option( 'gswp_threshold_cf7_submit', '0.5' );
update_option( 'gswp_threshold_checkout', '0.5' );
update_option( 'gswp_threshold_txn', '0.8' );
update_option( GSWP_Provider_Contact_Form_7::INTERNAL_OPTION, array(), false );

// --- Enable CF7's built-in Stripe with dummy keys ----------------------------
// The service reads its keys in the constructor and is a singleton, so set the
// option then reset the instance. Restored in cleanup. No real key is used and
// every Stripe HTTP call is stubbed below.
$saved_stripe = WPCF7::get_option( 'stripe' );
$reset_stripe = function () {
	$p = new ReflectionProperty( 'WPCF7_Stripe', 'instance' );
	$p->setAccessible( true );
	$p->setValue( null, null );
};
WPCF7::update_option( 'stripe', array( 'api_keys' => array( 'publishable' => 'pk_test_gswp_t35', 'secret' => 'sk_test_gswp_t35' ) ) );
$reset_stripe();
$stripe_on = WPCF7_Stripe::get_instance()->is_active();
$t( 'Stripe service activated for the run', $stripe_on );
if ( ! $stripe_on ) {
	echo "ABORT: could not activate CF7 Stripe; payment sections cannot run.\n";
	return;
}

// --- HTTP stubs (Google assessments + annotations, Stripe PaymentIntents) ----
$stub   = array( 'next' => array(), 'calls' => 0, 'bodies' => array(), 'annotates' => array() );
$stripe = array( 'creates' => 0, 'updates' => 0, 'pis' => array() );
$http   = function ( $pre, $args, $url ) use ( &$stub, &$stripe ) {
	$url = (string) $url;

	if ( false !== strpos( $url, 'api.stripe.com/v1/payment_intents' ) ) {
		$path = (string) parse_url( $url, PHP_URL_PATH );
		$method = isset( $args['method'] ) ? strtoupper( $args['method'] ) : 'POST';
		$json = function ( $data, $code = 200 ) {
			return array( 'headers' => array(), 'body' => wp_json_encode( $data ), 'response' => array( 'code' => $code, 'message' => 'OK' ), 'cookies' => array() );
		};

		if ( preg_match( '#/v1/payment_intents$#', $path ) ) {
			$stripe['creates']++;
			$id   = 'pi_t35_' . $stripe['creates'];
			$body = isset( $args['body'] ) ? (array) $args['body'] : array();
			$stripe['pis'][ $id ] = array(
				'id'            => $id,
				'client_secret' => $id . '_secret',
				'status'        => 'requires_payment_method',
				'amount'        => isset( $body['amount'] ) ? $body['amount'] : 0,
				'currency'      => isset( $body['currency'] ) ? $body['currency'] : '',
				'metadata'      => isset( $body['metadata'] ) ? (array) $body['metadata'] : array(),
			);
			return $json( $stripe['pis'][ $id ] );
		}

		if ( preg_match( '#/v1/payment_intents/([^/]+)$#', $path, $m ) ) {
			$id = urldecode( $m[1] );
			if ( ! isset( $stripe['pis'][ $id ] ) ) {
				return $json( array( 'error' => array( 'message' => 'No such payment_intent' ) ), 404 );
			}
			if ( 'GET' === $method ) {
				return $json( $stripe['pis'][ $id ] );
			}
			$stripe['updates']++;
			if ( isset( $args['body']['metadata'] ) ) {
				$stripe['pis'][ $id ]['metadata'] = (array) $args['body']['metadata'];
			}
			return $json( $stripe['pis'][ $id ] );
		}
		return $pre;
	}

	if ( false === strpos( $url, 'recaptchaenterprise.googleapis.com' ) ) {
		return $pre;
	}

	if ( false !== strpos( $url, ':annotate' ) ) {
		$stub['annotates'][] = json_decode( (string) $args['body'], true );
		return array( 'headers' => array(), 'body' => '{}', 'response' => array( 'code' => 200, 'message' => 'OK' ), 'cookies' => array() );
	}

	$stub['calls']++;
	$body             = json_decode( (string) $args['body'], true );
	$stub['bodies'][] = $body;
	$n                = $stub['next'];
	$resp             = array(
		'name'            => 'projects/test/assessments/t35-' . $stub['calls'],
		'tokenProperties' => array(
			'valid'  => ! isset( $n['valid'] ) || $n['valid'],
			'action' => isset( $body['event']['expectedAction'] ) ? $body['event']['expectedAction'] : '',
		),
		'riskAnalysis'    => array( 'score' => isset( $n['score'] ) ? $n['score'] : 0.9 ),
	);
	if ( isset( $n['valid'] ) && ! $n['valid'] ) {
		$resp['tokenProperties']['invalidReason'] = isset( $n['reason'] ) ? $n['reason'] : 'DUPE';
	}
	if ( isset( $n['risk'] ) ) {
		$resp['fraudPreventionAssessment'] = array( 'transactionRisk' => $n['risk'] );
	}
	return array( 'headers' => array(), 'body' => wp_json_encode( $resp ), 'response' => array( 'code' => 200, 'message' => 'OK' ), 'cookies' => array() );
};
add_filter( 'pre_http_request', $http, 10, 3 );

// --- Provider ----------------------------------------------------------------
$provider = GSWP_Form_Provider_Registry::is_on( 'contact-form-7' ) ? GSWP_Form_Provider_Registry::get( 'contact-form-7' ) : null;
if ( ! $provider ) {
	$provider = new GSWP_Provider_Contact_Form_7();
	$provider->register_hooks( new GSWP_Verifier() );
}
$vprop = new ReflectionProperty( $provider, 'verifier' );
$vprop->setAccessible( true );
$cache = new ReflectionProperty( 'GSWP_Verifier', 'token_cache' );
$cache->setAccessible( true );
$sub_inst = new ReflectionProperty( 'WPCF7_Submission', 'instance' );
$sub_inst->setAccessible( true );
$pend1 = new ReflectionProperty( $provider, 'pending_pass1' );
$pend1->setAccessible( true );
$penda = new ReflectionProperty( $provider, 'pending_assessment' );
$penda->setAccessible( true );
$anno = new ReflectionProperty( $provider, 'annotated' );
$anno->setAccessible( true );

// CF7's submission is a per-request singleton; a refusal removes Stripe's
// before_send_mail action for the rest of the request. Reset both between
// scenarios so each starts from the state a fresh PHP request would have.
$reset = function () use ( $sub_inst, $cache, $vprop, $provider, $pend1, $penda, $anno ) {
	$_POST = array();
	$sub_inst->setValue( null, null );
	$cache->setValue( $vprop->getValue( $provider ), array() );
	$pend1->setValue( $provider, array() );
	$penda->setValue( $provider, array() );
	$anno->setValue( $provider, array() );
	if ( ! has_action( 'wpcf7_before_send_mail', 'wpcf7_stripe_before_send_mail' ) ) {
		add_action( 'wpcf7_before_send_mail', 'wpcf7_stripe_before_send_mail', 10, 3 );
	}
};

// --- Fixtures ----------------------------------------------------------------
$make_form = function ( $title, $template ) {
	$form = WPCF7_ContactForm::get_template( array( 'title' => $title ) );
	$form->set_properties( array(
		'form'                => $template,
		'additional_settings' => "skip_mail: on\n",
	) );
	$id = $form->save();
	return $id ? WPCF7_ContactForm::get_instance( $id ) : null;
};
$plain_tpl  = '[text* your-name] [email* your-email] [textarea your-message] [submit "Send"]';
$stripe_tpl = '[text* your-name] [email* your-email] [stripe amount:500 currency:USD] [submit "Pay"]';
$plain  = $make_form( 'GSWP t35 Plain ' . wp_generate_password( 6, false ), $plain_tpl );
$pay    = $make_form( 'GSWP t35 Stripe ' . wp_generate_password( 6, false ), $stripe_tpl );
$gap    = $make_form( 'GSWP t35 Gap ' . wp_generate_password( 6, false ), $plain_tpl );
$t( 'fixtures created', $plain && $pay && $gap, sprintf( 'plain #%d, stripe #%d, gap #%d', $plain ? $plain->id() : 0, $pay ? $pay->id() : 0, $gap ? $gap->id() : 0 ) );
if ( ! $plain || ! $pay || ! $gap ) {
	echo "ABORT: fixture creation failed.\n";
	return;
}

$_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 (GSWP t35 harness)';
$_SERVER['REMOTE_ADDR']     = '203.0.113.35';

$base_post = function ( $form ) {
	return array(
		'_wpcf7'                 => $form->id(),
		'_wpcf7_version'         => WPCF7_VERSION,
		'_wpcf7_locale'          => $form->locale(),
		'_wpcf7_unit_tag'        => 'wpcf7-f' . $form->id() . '-o1',
		'_wpcf7_container_post'  => 0,
		'_wpcf7_posted_data_hash' => '',
		'your-name'              => 'Pat Applicant',
		'your-email'             => 'qa-t35@onedog.solutions',
		'your-message'           => 'I love dogs.',
	);
};
$submit = function ( $form, $extra ) use ( $reset, $base_post ) {
	$reset();
	$_POST = array_merge( $base_post( $form ), $extra );
	if ( is_user_logged_in() && $form->nonce_is_active() ) {
		$_POST['_wpnonce'] = wpcf7_create_nonce();
	}
	return $form->submit();
};
$seed_injection = function ( $form_id ) {
	$inj = (array) get_option( GSWP_Provider_Contact_Form_7::INJECTION_OPTION, array() );
	$inj[ (int) $form_id ] = time();
	update_option( GSWP_Provider_Contact_Form_7::INJECTION_OPTION, $inj, false );
};
$seed_injection( $plain->id() );
$seed_injection( $pay->id() );

// --- 1. Classification -------------------------------------------------------
$pol_p = $provider->form_policy( $plain->id() );
$pol_s = $provider->form_policy( $pay->id() );
$chk( '1 plain form: non-strict, action submit, context cf7_submit', ! $provider->form_is_strict( $plain->id() ) && 'submit' === $pol_p['action'] && 'cf7_submit' === $pol_p['context'] );
$chk( '1 stripe form: strict, action checkout, context checkout', $provider->form_is_strict( $pay->id() ) && 'checkout' === $pol_s['action'] && 'checkout' === $pol_s['context'] );
$chk( '1 stripe form detected from the [stripe] tag', $provider->form_has_payment( $pay->id() ) && ! $provider->form_has_payment( $plain->id() ) );
$chk( '1 native captcha state off (no CF7 keys)', 'off' === $provider->native_captcha_state( $plain->id() ) );
$notes = $provider->audit_notes( $pay->id() );
$chk( '1 audit notes flag the payment form', ! empty( $notes['is_payment'] ) && array_key_exists( 'subscribers_only', $notes ) && array_key_exists( 'flamingo_active', $notes ) );

// --- 2. Injection ------------------------------------------------------------
WPCF7_ContactForm::get_instance( $plain->id() );
$html = $plain->form_html();
$chk( '2 token field injected inside the form', false !== strpos( $html, 'name="_gswp_recaptcha_token"' ) && false !== strpos( $html, 'class="g-recaptcha-response"' ) );
$chk( '2 token field carries action submit', false !== strpos( $html, 'data-recaptcha-action="submit"' ) );
$chk( '2 spent companion field injected', false !== strpos( $html, 'name="_gswp_cf7_spent"' ) && false !== strpos( $html, 'data-gswp-spent-field="_gswp_cf7_spent"' ) );
WPCF7_ContactForm::get_instance( $pay->id() );
$html_s = $pay->form_html();
$chk( '2 payment token field carries action checkout', false !== strpos( $html_s, 'data-recaptcha-action="checkout"' ) );
$chk( '2 injection recorded', $provider->last_injection( $plain->id() ) > 0 );

// --- 3. Standard form: low score is filed as spam ----------------------------
$stub['next'] = array( 'score' => 0.3 );
$r = $submit( $plain, array( '_gswp_recaptcha_token' => 'tok-p-low' ) );
$chk( '3 low score: status spam', 'spam' === $r['status'], $r['status'] );
$chk( '3 exactly one assessment', 1 === $stub['calls'] );
$last = $provider->last_rejection( $plain->id() );
$chk( '3 coverage report records low score', is_array( $last ) && 'recaptcha_low_score' === $last['reason'], is_array( $last ) ? $last['reason'] : 'none' );

// --- 4. Standard form: passing score sends -----------------------------------
$stub['next'] = array( 'score' => 0.9 );
$r = $submit( $plain, array( '_gswp_recaptcha_token' => 'tok-p-ok' ) );
$chk( '4 passing score: status mail_sent', 'mail_sent' === $r['status'], $r['status'] );

// --- 5. Missing token, internal exemption, coverage gap ----------------------
$stub['next'] = array( 'score' => 0.9 );
$r = $submit( $plain, array() );
$chk( '5 injected form, no token: filed as spam', 'spam' === $r['status'], $r['status'] );
$last = $provider->last_rejection( $plain->id() );
$chk( '5 rejection reason is missing token', is_array( $last ) && 'missing token' === $last['reason'] );

update_option( GSWP_Provider_Contact_Form_7::INTERNAL_OPTION, array( $plain->id() ), false );
$r = $submit( $plain, array() );
$chk( '5 internal form, no token: admitted', 'mail_sent' === $r['status'], $r['status'] );
update_option( GSWP_Provider_Contact_Form_7::INTERNAL_OPTION, array(), false );

$gap_seen = 0;
$gap_hook = function () use ( &$gap_seen ) { $gap_seen++; };
add_action( 'gswp_form_coverage_gap', $gap_hook );
$r = $submit( $gap, array() );
remove_action( 'gswp_form_coverage_gap', $gap_hook );
$chk( '5 never-injected form, no token: admitted (coverage gap)', 'mail_sent' === $r['status'], $r['status'] );
$chk( '5 coverage gap action fired', 1 === $gap_seen );

// --- 6. Stripe Pass 1: low score refuses neutrally, no PaymentIntent ---------
$creates0 = $stripe['creates'];
$stub['next'] = array( 'score' => 0.2 );
$r = $submit( $pay, array( '_gswp_recaptcha_token' => 'tok-s-low' ) );
$chk( '6 low score: status aborted (never spam)', 'aborted' === $r['status'], $r['status'] );
$chk( '6 neutral message, not the spam text', false === strpos( $r['message'], 'spam' ) && '' !== $r['message'], $r['message'] );
$chk( '6 NO PaymentIntent created', 0 === $stripe['creates'] - $creates0, ( $stripe['creates'] - $creates0 ) . ' creates' );
$last = $provider->last_rejection( $pay->id() );
$chk( '6 rejection recorded', is_array( $last ) && 'recaptcha_low_score' === $last['reason'], is_array( $last ) ? $last['reason'] : 'none' );
$chk( '6 failed verdict held for the token', false !== get_transient( GSWP_Provider_Contact_Form_7::PRECHECK_PREFIX . substr( hash( 'sha256', 'tok-s-low' ), 0, 32 ) ) );

// --- 7. Failed Pass 1 re-post: replay the refusal, no second roll ------------
$calls0 = $stub['calls'];
$creates0 = $stripe['creates'];
$stub['next'] = array( 'score' => 0.9 );
$r = $submit( $pay, array( '_gswp_recaptcha_token' => 'tok-s-fresh', '_gswp_cf7_spent' => 'tok-s-low' ) );
$chk( '7 fresh token + spent=refused: refused, 0 Google calls', 'aborted' === $r['status'] && 0 === $stub['calls'] - $calls0, $r['status'] );
$chk( '7 still no PaymentIntent', 0 === $stripe['creates'] - $creates0 );

$calls0 = $stub['calls'];
$stub['next'] = array( 'score' => 0.9 );
$r = $submit( $pay, array( '_gswp_recaptcha_token' => 'tok-s-fresh2', '_gswp_cf7_spent' => 'tok-s-bogus' ) );
$chk( '7 unknown spent token: fresh token assessed', 1 === $stub['calls'] - $calls0 );
$chk( '7 unknown spent + passing score: payment_required', 'payment_required' === $r['status'], $r['status'] );

// --- 8. Stripe Pass 1 pass → Pass 2 admits the captured payment --------------
// Supply a billing address so transactionData is built (core CF7 collects none).
$billing = function () { return array( 'regionCode' => 'US', 'postalCode' => '78201' ); };
add_filter( 'gswp_cf7_billing_address', $billing );
$creates0 = $stripe['creates'];
$calls0 = $stub['calls'];
$stub['next'] = array( 'score' => 0.9, 'risk' => 0.05 );
$r1 = $submit( $pay, array( '_gswp_recaptcha_token' => 'tok-s-ok' ) );
remove_filter( 'gswp_cf7_billing_address', $billing );
$sent = end( $stub['bodies'] );
$txn  = isset( $sent['event']['transactionData'] ) ? $sent['event']['transactionData'] : null;
$chk( '8 Pass 1: status payment_required', 'payment_required' === $r1['status'], $r1['status'] );
$chk( '8 Pass 1: exactly one PaymentIntent created', 1 === $stripe['creates'] - $creates0 );
$pi_id = isset( $r1['stripe']['payment_intent']['id'] ) ? $r1['stripe']['payment_intent']['id'] : '';
$chk( '8 Pass 1 result carries the PI id', '' !== $pi_id, $pi_id );
$chk( '8 transactionData sent', is_array( $txn ) );
$chk( '8 minor-unit amount converted (500 → 5.00)', is_array( $txn ) && abs( (float) $txn['value'] - 5.0 ) < 0.001, is_array( $txn ) ? (string) $txn['value'] : '' );
$chk( '8 currency and billing sent', is_array( $txn ) && 'USD' === $txn['currencyCode'] && 'US' === $txn['billingAddress']['regionCode'] && '78201' === $txn['billingAddress']['postalCode'] );
$chk( '8 payer email sent', is_array( $txn ) && isset( $txn['user']['email'] ) && 'qa-t35@onedog.solutions' === $txn['user']['email'] );
$chk( '8 Pass 1 verdict bound to the PI', false !== get_transient( GSWP_Provider_Contact_Form_7::PI_PREFIX . substr( hash( 'sha256', $pi_id ), 0, 32 ) ) );
$pass1_name = 'projects/test/assessments/t35-' . $stub['calls'];

// The browser captured the card between passes: mark the PI succeeded and
// re-submit with the PI id and the posted-data hash CF7 handed back.
$stripe['pis'][ $pi_id ]['status'] = 'succeeded';
$calls0 = $stub['calls'];
$creates0 = $stripe['creates'];
$annot0 = count( $stub['annotates'] );
$reset();
$_POST = array_merge( $base_post( $pay ), array(
	'_gswp_recaptcha_token'        => 'tok-s-pass2',
	'_wpcf7_stripe_payment_intent' => $pi_id,
	'_wpcf7_posted_data_hash'      => $r1['posted_data_hash'],
) );
$r2 = $pay->submit();
$chk( '8 Pass 2: status mail_sent (captured payment admitted)', 'mail_sent' === $r2['status'], $r2['status'] );
$chk( '8 Pass 2: no second Google assessment', 0 === $stub['calls'] - $calls0, ( $stub['calls'] - $calls0 ) . ' calls' );
$chk( '8 Pass 2: no new PaymentIntent', 0 === $stripe['creates'] - $creates0 );
$chk( '8 Pass 2: PI marked complete', isset( $stripe['pis'][ $pi_id ]['metadata']['wpcf7_complete'] ) );
$chk( '8 passing binding consumed (single use)', false === get_transient( GSWP_Provider_Contact_Form_7::PI_PREFIX . substr( hash( 'sha256', $pi_id ), 0, 32 ) ) );
$annot = end( $stub['annotates'] );
$chk( '8 capture annotated LEGITIMATE / PAYMENT_CAPTURE', count( $stub['annotates'] ) > $annot0 && is_array( $annot ) && 'LEGITIMATE' === $annot['annotation'] && isset( $annot['transactionEvent']['eventType'] ) && 'PAYMENT_CAPTURE' === $annot['transactionEvent']['eventType'], wp_json_encode( $annot ) );

// --- 9. Pass 2 with no held verdict still admits -----------------------------
$creates0 = $stripe['creates'];
$stub['next'] = array( 'score' => 0.9 );
$r1 = $submit( $pay, array( '_gswp_recaptcha_token' => 'tok-s-ok9' ) );
$pi9 = isset( $r1['stripe']['payment_intent']['id'] ) ? $r1['stripe']['payment_intent']['id'] : '';
delete_transient( GSWP_Provider_Contact_Form_7::PI_PREFIX . substr( hash( 'sha256', $pi9 ), 0, 32 ) );
$stripe['pis'][ $pi9 ]['status'] = 'succeeded';
$calls0 = $stub['calls'];
$reset();
$_POST = array_merge( $base_post( $pay ), array(
	'_gswp_recaptcha_token'        => 'tok-s-pass9',
	'_wpcf7_stripe_payment_intent' => $pi9,
	'_wpcf7_posted_data_hash'      => $r1['posted_data_hash'],
) );
$r2 = $pay->submit();
$chk( '9 expired binding: captured payment still admitted', 'mail_sent' === $r2['status'], $r2['status'] );
$chk( '9 no assessment on the unbound Pass 2', 0 === $stub['calls'] - $calls0 );

// --- 10. Admission policy, transaction risk, minor-unit conversion -----------
// Low score but a cleared fraud verdict admits the payment (2.28.0 rule).
$stub['next'] = array( 'score' => 0.2, 'risk' => 0.1 );
$r = $submit( $pay, array( '_gswp_recaptcha_token' => 'tok-s-vpn' ) );
$chk( '10 low score + transactionRisk 0.10: admitted', 'payment_required' === $r['status'], $r['status'] );

// Carding shape: low score AND high risk, blocking on. The low-score refusal
// comes FIRST (the same order as Fluent Forms): refused, no PI, reason
// recaptcha_low_score. gswp_checkout_blocked belongs to the branch below —
// a payment the score admitted but the fraud model flagged.
update_option( 'gswp_txn_block', '1' );
$blocked = 0;
$block_hook = function () use ( &$blocked ) { $blocked++; };
add_action( 'gswp_checkout_blocked', $block_hook );
$creates0 = $stripe['creates'];
$stub['next'] = array( 'score' => 0.1, 'risk' => 0.95 );
$r = $submit( $pay, array( '_gswp_recaptcha_token' => 'tok-s-card' ) );
$chk( '10 low score + high risk: refused', 'aborted' === $r['status'], $r['status'] );
$chk( '10 carding attempt created no PaymentIntent', 0 === $stripe['creates'] - $creates0 );
$last = $provider->last_rejection( $pay->id() );
$chk( '10 carding refused as low score (FF parity)', is_array( $last ) && 'recaptcha_low_score' === $last['reason'], is_array( $last ) ? $last['reason'] : 'none' );

// The score admitted it, the fraud model flagged it: Transaction Defense blocks.
$creates0 = $stripe['creates'];
$stub['next'] = array( 'score' => 0.9, 'risk' => 0.95 );
$r = $submit( $pay, array( '_gswp_recaptcha_token' => 'tok-s-risk' ) );
remove_action( 'gswp_checkout_blocked', $block_hook );
update_option( 'gswp_txn_block', '0' );
$chk( '10 passing score + high risk: refused', 'aborted' === $r['status'], $r['status'] );
$chk( '10 gswp_checkout_blocked fired', 1 === $blocked );
$chk( '10 risk-blocked attempt created no PaymentIntent', 0 === $stripe['creates'] - $creates0 );
$last = $provider->last_rejection( $pay->id() );
$chk( '10 rejection reason transaction risk', is_array( $last ) && 'transaction risk' === $last['reason'], is_array( $last ) ? $last['reason'] : 'none' );

// Minor-unit conversion, directly (zero- and three-decimal currencies).
$m2m = new ReflectionMethod( $provider, 'minor_to_major' );
$m2m->setAccessible( true );
$chk( '10 USD 1099 → 10.99', abs( $m2m->invoke( $provider, 1099, 'USD' ) - 10.99 ) < 0.001 );
$chk( '10 JPY 1099 → 1099 (zero-decimal)', abs( $m2m->invoke( $provider, 1099, 'JPY' ) - 1099.0 ) < 0.001 );
$chk( '10 KWD 1099 → 1.099 (three-decimal)', abs( $m2m->invoke( $provider, 1099, 'KWD' ) - 1.099 ) < 0.0001 );
$chk( '10 lowercase currency normalised', abs( $m2m->invoke( $provider, 500, 'jpy' ) - 500.0 ) < 0.001 );

// --- Cleanup -----------------------------------------------------------------
remove_filter( 'pre_http_request', $http, 10 );
foreach ( array( $plain, $pay, $gap ) as $form ) {
	wp_delete_post( $form->id(), true );
}
foreach ( array( 'tok-s-low', 'tok-s-ok', 'tok-s-ok9', 'tok-s-vpn', 'tok-s-card', 'tok-s-risk' ) as $tok ) {
	delete_transient( GSWP_Provider_Contact_Form_7::PRECHECK_PREFIX . substr( hash( 'sha256', $tok ), 0, 32 ) );
}
foreach ( $stripe['pis'] as $id => $pi ) {
	delete_transient( GSWP_Provider_Contact_Form_7::PI_PREFIX . substr( hash( 'sha256', $id ), 0, 32 ) );
}
// Restore Stripe through the raw option: WPCF7::update_option() merges into
// 'wpcf7', and a saved value of false (key absent before the run) must remove
// the key again, not store false. Assert on the state that actually holds.
$raw_wpcf7 = get_option( 'wpcf7' );
if ( is_array( $raw_wpcf7 ) ) {
	if ( false === $saved_stripe ) {
		unset( $raw_wpcf7['stripe'] );
	} else {
		$raw_wpcf7['stripe'] = $saved_stripe;
	}
	update_option( 'wpcf7', $raw_wpcf7 );
}
$reset_stripe();
$chk( 'cleanup: Stripe service inactive again', ! WPCF7_Stripe::get_instance()->is_active() );
foreach ( $saved as $opt => $val ) {
	if ( null === $val ) {
		delete_option( $opt );
	} else {
		update_option( $opt, $val, false );
	}
}
$reset();

printf( "\n%s — %d failure(s).\n", 0 === $fail ? 'ALL PASS' : 'FAILURES', $fail );