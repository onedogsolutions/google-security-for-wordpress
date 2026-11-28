<?php
// GSWP manual test 36 — WS Form provider, exercised through the REAL verifier
// and the REAL WS Form submission pipeline (WS_Form_Submit::setup_from_post()
// → wsf_actions_post → the database / Stripe actions), with only Google's and
// Stripe's HTTP responses stubbed.
//
// Run with: wp eval-file tests/manual/36-ws-form.php
// or paste into the One Dog Test Novamira execute-php tool. Self-cleaning: it
// creates throwaway forms from WS Form's own templates, temporarily configures
// the Stripe Elements add-on with dummy test keys (restored afterwards), runs
// every scenario, then deletes the forms and submissions and restores every
// option it touched. Nothing reaches Google or Stripe.
//
// Written for v2.33.0 (Phase 65). The WS Form-specific facts this asserts on,
// each read from installed WS Form PRO 1.12.3 + Stripe Elements 1.5.8 source
// before the provider was written (see docs/plans/AUDIT-ws-form-source.md):
//
//  1. The token travels in $_POST['_gswp_recaptcha_token'], declared through
//     wsf_submit_hidden_fields and rendered client-side at post time.
//  2. A non-payment form is scored in wsf_submit_validate; a low score is filed
//     as spam through wsf_submit_spam_check (return WS_FORM_SPAM_LEVEL_MAX).
//     The database action writes status='spam' and every other action is
//     skipped, while the response stays success-shaped.
//  3. A payment form is classified from its Stripe CARD FIELD, not an action
//     row: the stri_el_cc mask renders the transport inputs and the add-on
//     appends its own action at post time. A refusal returns a {action:message}
//     validation action, so WS Form runs NO actions (no record, no PI).
//  4. The charge happens client-side BETWEEN the save/init and submit/success
//     passes, so the success pass must ADMIT a captured payment, redeeming the
//     init verdict bound to the submit hash / PaymentIntent id.
//  5. transactionData.value resolves EXACTLY as the add-on's get_amount():
//     empty / #ecommerce_cart_total meta → posted cart total; anything else IS
//     the amount. This harness asserts the value Google receives equals the
//     amount Stripe charges, in both branches.
//
// Per the Phase 57 lesson: assert on what crosses the wire — the assessment
// request body actually sent, the number of Google calls and Stripe
// create_payment_intent calls, the submit status WS Form actually wrote — not
// on the presence of the code meant to produce them.

$t    = function ( $label, $ok, $d = '' ) {
	printf( "%s  %s%s\n", $ok ? 'PASS' : 'FAIL', $label, '' !== $d ? " [{$d}]" : '' );
};
$fail = 0;
$chk  = function ( $label, $ok, $d = '' ) use ( $t, &$fail ) {
	$t( $label, $ok, $d );
	if ( ! $ok ) {
		$fail++;
	}
};

// --- Preflight ---------------------------------------------------------------
if ( ! defined( 'WS_FORM_VERSION' ) || ! class_exists( 'WS_Form_Submit' ) || ! function_exists( 'wsf_form_get_all' ) ) {
	echo "SKIP: WS Form is not active.\n";
	return;
}
if ( ! class_exists( 'GSWP_Provider_WS_Form' ) ) {
	echo "SKIP: needs GSWP >= 2.33.0 (the WS Form provider).\n";
	return;
}
if ( 'enterprise' !== get_option( 'gswp_key_type', 'classic' ) || ! GSWP_Recaptcha_Loader::will_load() ) {
	echo "SKIP: needs an Enterprise key configured (the assessment path is what is exercised).\n";
	return;
}
$stripe_available = class_exists( 'WS_Form_Action' ) && isset( WS_Form_Action::$actions['stripeelements'] );
if ( ! $stripe_available ) {
	echo "NOTE: Stripe Elements add-on not active; payment sections will be skipped.\n";
}

// --- Options snapshot --------------------------------------------------------
$opt_keys = array(
	'gswp_form_providers_enabled',
	'gswp_provider_ws_form_enabled',
	'gswp_txn_defense',
	'gswp_txn_block',
	'gswp_threshold_wsf_submit',
	'gswp_threshold_wsf_register',
	'gswp_threshold_wsf_password',
	'gswp_threshold_checkout',
	'gswp_threshold_txn',
	GSWP_Provider_WS_Form::INJECTION_OPTION,
	GSWP_Provider_WS_Form::REJECTION_OPTION,
	GSWP_Provider_WS_Form::INTERNAL_OPTION,
);
$saved = array();
foreach ( $opt_keys as $opt ) {
	$saved[ $opt ] = get_option( $opt, null );
}
update_option( 'gswp_form_providers_enabled', '1' );
update_option( 'gswp_provider_ws_form_enabled', '1' );
update_option( 'gswp_txn_defense', '1' );
update_option( 'gswp_txn_block', '0' );
update_option( 'gswp_threshold_wsf_submit', '0.5' );
update_option( 'gswp_threshold_wsf_register', '0.5' );
update_option( 'gswp_threshold_wsf_password', '0.5' );
update_option( 'gswp_threshold_checkout', '0.5' );
update_option( 'gswp_threshold_txn', '0.8' );
update_option( GSWP_Provider_WS_Form::INTERNAL_OPTION, array(), false );

// --- Activate the Stripe Elements add-on with dummy keys ---------------------
// The add-on reads its keys in load_config_plugin() and only registers the
// stri_el_cc field type when configured. The constructor already ran (unconfigured),
// so re-load the config and add the field-type filter by hand. Restored in cleanup.
$saved_stripe = array();
$stripe_act   = null;
if ( $stripe_available ) {
	$stripe_act = WS_Form_Action::$actions['stripeelements'];
	foreach ( array( 'environment', 'test_publishable_key', 'test_secret_key' ) as $k ) {
		$saved_stripe[ 'action_stripeelements_' . $k ] = WS_Form_Common::option_get( 'action_stripeelements_' . $k, null );
	}
	WS_Form_Common::option_set( 'action_stripeelements_environment', 'test' );
	WS_Form_Common::option_set( 'action_stripeelements_test_publishable_key', 'pk_test_gswp_t36' );
	WS_Form_Common::option_set( 'action_stripeelements_test_secret_key', 'sk_test_gswp_t36' );
	$stripe_act->load_config_plugin();
	add_filter( 'wsf_config_field_types', array( $stripe_act, 'config_field_types' ), 10, 2 );
	$chk( 'Stripe add-on activated for the run', (bool) $stripe_act->configured );
	if ( ! $stripe_act->configured ) {
		echo "ABORT: could not configure Stripe Elements; payment sections cannot run.\n";
		return;
	}
}

// --- HTTP stubs (Google assessments + annotations, Stripe PaymentIntents) ----
$stub   = array( 'next' => array(), 'calls' => 0, 'bodies' => array(), 'annotates' => array() );
$stripe = array( 'creates' => 0, 'pis' => array() );
$mail   = array( 'attempts' => 0 );
$http   = function ( $pre, $args, $url ) use ( &$stub, &$stripe ) {
	$url = (string) $url;

	if ( false !== strpos( $url, 'api.stripe.com/v1/payment_intents' ) ) {
		$path   = (string) parse_url( $url, PHP_URL_PATH );
		$method = isset( $args['method'] ) ? strtoupper( $args['method'] ) : 'POST';
		$json   = function ( $data, $code = 200 ) {
			return array( 'headers' => array(), 'body' => wp_json_encode( $data ), 'response' => array( 'code' => $code, 'message' => 'OK' ), 'cookies' => array() );
		};

		if ( preg_match( '#/v1/payment_intents$#', $path ) ) {
			$stripe['creates']++;
			$id   = 'pi_t36_' . $stripe['creates'];
			$body = array();
			if ( isset( $args['body'] ) ) {
				parse_str( (string) $args['body'], $body ); // add-on posts http_build_query.
			}
			$stripe['pis'][ $id ] = array(
				'id'            => $id,
				'client_secret' => $id . '_secret',
				'status'        => 'requires_payment_method',
				'amount'        => isset( $body['amount'] ) ? $body['amount'] : 0,
				'currency'      => isset( $body['currency'] ) ? $body['currency'] : '',
				'metadata'      => array(),
			);
			return $json( $stripe['pis'][ $id ] );
		}

		if ( preg_match( '#/v1/payment_intents/([^/]+)$#', $path, $m ) ) {
			$id = urldecode( $m[1] );
			if ( ! isset( $stripe['pis'][ $id ] ) ) {
				return $json( array( 'error' => array( 'message' => 'No such payment_intent' ) ), 404 );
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
		'name'            => 'projects/test/assessments/t36-' . $stub['calls'],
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
// Count mail attempts without sending: a spam filing must skip the email action.
$mail_hook = function ( $pre, $atts ) use ( &$mail ) {
	$mail['attempts']++;
	return true;
};
add_filter( 'pre_wp_mail', $mail_hook, 10, 2 );

// --- Provider ----------------------------------------------------------------
$provider = GSWP_Form_Provider_Registry::get( 'ws-form' );
if ( ! $provider ) {
	$provider = new GSWP_Provider_WS_Form();
}
$vprop = new ReflectionProperty( $provider, 'verifier' );
$vprop->setAccessible( true );
$verifier = $vprop->getValue( $provider );
if ( ! $verifier instanceof GSWP_Verifier ) {
	$verifier = new GSWP_Verifier();
}
// The registry only registers hooks at boot when the provider option was on.
// The harness turns it on mid-request, so ensure the hooks exist. WP dedupes
// identical callbacks, so re-registering the same instance is safe.
$provider->register_hooks( $verifier );
$chk( 'provider hooks registered', false !== has_filter( 'wsf_submit_validate' ) );

$cache = new ReflectionProperty( 'GSWP_Verifier', 'token_cache' );
$cache->setAccessible( true );
$rp = array();
foreach ( array( 'memo', 'spam_verdicts', 'pending_assessment', 'pending_pass1', 'verified_pi', 'annotated', 'refused', 'rendered' ) as $prop ) {
	$rp[ $prop ] = new ReflectionProperty( $provider, $prop );
	$rp[ $prop ]->setAccessible( true );
}

// WS Form keeps request-global statics (spam level, action counts, and the
// group / section / field caches). Reset them between scenarios so each starts
// like a fresh request.
$reset = function () use ( $cache, $vprop, $provider, $rp ) {
	$_POST = array();
	$cache->setValue( $vprop->getValue( $provider ), array() );
	foreach ( $rp as $prop ) {
		$prop->setValue( $provider, array() );
	}
	if ( class_exists( 'WS_Form_Action' ) ) {
		WS_Form_Action::$spam_level       = null;
		WS_Form_Action::$action_post_count = array();
	}
	// class-ws-form-common.php caches groups, sections AND fields in three
	// form-agnostic statics, and the "empty" sentinel is FALSE, not array():
	//   if(!$no_cache && (self::$sections !== false)) { return self::$sections; }
	// Resetting only $fields — or resetting it to array() — leaves $sections
	// pinned to the first form read for the rest of the request, so every later
	// submit reads and validates its PREDECESSOR's fields. Reset all three.
	foreach ( array( 'groups', 'sections', 'fields' ) as $wsf_cache ) {
		if ( property_exists( 'WS_Form_Common', $wsf_cache ) ) {
			$f = new ReflectionProperty( 'WS_Form_Common', $wsf_cache );
			$f->setAccessible( true );
			$f->setValue( null, false );
		}
	}
};

// --- Fixtures ----------------------------------------------------------------
$created = array();
$make    = function ( $template ) use ( &$created ) {
	$f   = new WS_Form_Form();
	$fid = (int) $f->db_create_from_template( $template );
	if ( ! $fid ) {
		return 0;
	}
	$p = new WS_Form_Form();
	$p->id = $fid;
	$p->db_publish();
	$created[] = $fid;
	return $fid;
};
$plain = $make( 'contact-us' );
$gap   = $make( 'contact-us' );
$save  = $make( 'save-continue' );
$rc    = $make( 'recaptcha' );
$hc    = $make( 'hcaptcha' );
$ts    = $make( 'turnstile' );
$pay   = $stripe_available ? $make( 'stripe-elements-basic' ) : 0;
$chk( 'fixtures created', $plain && $gap && $save && $rc && $hc && $ts && ( ! $stripe_available || $pay ), sprintf( 'plain #%d gap #%d save #%d rc #%d hc #%d ts #%d pay #%d', $plain, $gap, $save, $rc, $hc, $ts, $pay ) );
if ( ! $plain || ! $gap || ! $save ) {
	echo "ABORT: fixture creation failed.\n";
	return;
}

// A password-changing form: contact-us plus a password field.
$pw      = $make( 'contact-us' );
$pw_id   = 0;
if ( $pw ) {
	$o   = wsf_form_get_object( $pw );
	$sid = $o->groups[0]->sections[0]->id;
	$fl  = new WS_Form_Field();
	$fl->section_id = $sid;
	$fl->type       = 'password';
	$fl->label      = 'Password';
	$pw_id          = (int) $fl->db_create();
	$p = new WS_Form_Form();
	$p->id = $pw;
	$p->db_publish();
}

// Locate the Stripe card field and the native reCAPTCHA field dynamically.
$cc_id = 0;
$rc_id = 0;
if ( $pay ) {
	foreach ( WS_Form_Common::get_fields_from_form( wsf_form_get_object( $pay ), true ) as $k => $fl ) {
		if ( 'stri_el_cc' === ( is_object( $fl ) ? $fl->type : $fl['type'] ) ) {
			$cc_id = (int) $k;
		}
	}
}
foreach ( WS_Form_Common::get_fields_from_form( wsf_form_get_object( $rc ), true ) as $k => $fl ) {
	if ( 'recaptcha' === ( is_object( $fl ) ? $fl->type : $fl['type'] ) ) {
		$rc_id = (int) $k;
	}
}

// Fill a form's scalar fields so native validation passes. Field POST names are
// WS_FORM_FIELD_PREFIX . id ('field_{id}'); ids are discovered, never hardcoded.
$fill = function ( $form_id ) {
	$post = array();
	foreach ( WS_Form_Common::get_fields_from_form( wsf_form_get_object( $form_id ), true ) as $k => $fl ) {
		$type = is_object( $fl ) ? $fl->type : $fl['type'];
		switch ( $type ) {
			case 'text':
			case 'hidden':
			case 'password':
				$post[ 'field_' . $k ] = 'Pat Applicant';
				break;
			case 'email':
				$post[ 'field_' . $k ] = 'qa-t36@onedog.solutions';
				break;
			case 'tel':
				$post[ 'field_' . $k ] = '555-0100';
				break;
			case 'textarea':
			case 'texteditor':
				$post[ 'field_' . $k ] = 'I love dogs.';
				break;
			case 'number':
			case 'price':
				$post[ 'field_' . $k ] = '10';
				break;
		}
	}
	return $post;
};

$_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 (GSWP t36 harness)';
$_SERVER['REMOTE_ADDR']     = '203.0.113.36';

// Every submit hash the run produces. The init verdict is bound to the hash as
// well as to the PI, and an admitted init that is never followed by a success
// pass (section 13's admission-policy cases) leaves that binding behind. Track
// them so cleanup can remove all three binding families, not just two.
$hashes = array();

// Drive a real submission. setup_from_post() runs field validation, the
// wsf_submit_validate filter (our scoring) and wsf_submit_spam_check; then the
// action run fires wsf_actions_post_complete (captured here) and we fire
// wsf_submit_post_complete ourselves, because api_post_complete() would
// terminate the request with a JSON response.
$drive = function ( $form_id, $extra, $post_mode = 'submit' ) use ( $reset, $fill, &$hashes ) {
	$reset();
	$_POST = array_merge(
		array(
			'wsf_form_id'   => $form_id,
			'wsf_post_mode' => $post_mode,
			'wsf_nonce'     => wp_create_nonce( 'wsf_post' ),
		),
		$fill( $form_id ),
		$extra
	);
	$s = new WS_Form_Submit();
	$s->setup_from_post( false, true );
	$hashes[] = $s->hash;
	$r = array( 'submit' => $s, 'errors' => $s->error_validation_actions, 'complete' => null, 'ran' => false );
	if ( count( $s->error_validation_actions ) > 0 ) {
		return $r; // A refusal: WS Form runs no actions.
	}
	$cb = function ( $arr ) use ( &$r ) {
		$r['complete'] = $arr;
	};
	add_action( 'wsf_actions_post_complete', $cb, 10, 1 );
	do_action( 'wsf_actions_post', $s->form_object, $s, 'wsf_actions_post_complete', $s->row_id_filter, false, true );
	remove_action( 'wsf_actions_post_complete', $cb, 10 );
	$r['ran'] = true;
	do_action( 'wsf_submit_post_complete', $s );
	return $r;
};
$seed_injection = function ( $form_id ) {
	$inj = (array) get_option( GSWP_Provider_WS_Form::INJECTION_OPTION, array() );
	$inj[ (int) $form_id ] = time();
	update_option( GSWP_Provider_WS_Form::INJECTION_OPTION, $inj, false );
};
$seed_injection( $plain );
$seed_injection( $save );
if ( $pay ) {
	$seed_injection( $pay );
}
if ( $pw ) {
	$seed_injection( $pw );
}

// --- 1. Classification -------------------------------------------------------
$pol_p = $provider->form_policy( $plain );
$chk( '1 plain: non-strict, action submit, context wsf_submit', ! $provider->form_is_strict( $plain ) && 'submit' === $pol_p['action'] && 'wsf_submit' === $pol_p['context'] );
$chk( '1 plain: no payment, native captcha off', ! $provider->form_has_payment( $plain ) && 'off' === $provider->native_captcha_state( $plain ) && $provider->form_is_eligible( $plain ) );
if ( $pw ) {
	$pol_w = $provider->form_policy( $pw );
	$chk( '1 password form: action password_reset, context wsf_password, non-strict', 'password_reset' === $pol_w['action'] && 'wsf_password' === $pol_w['context'] && ! $provider->form_is_strict( $pw ) && $provider->form_changes_password( $pw ) );
}
if ( $pay ) {
	$pol_s = $provider->form_policy( $pay );
	$chk( '1 stripe form: strict, action checkout, context checkout', $provider->form_is_strict( $pay ) && 'checkout' === $pol_s['action'] && 'checkout' === $pol_s['context'] );
	$chk( '1 stripe form detected from the CARD FIELD (no action row)', $provider->form_has_payment( $pay ) && $cc_id > 0 );
	$notes = $provider->audit_notes( $pay );
	$chk( '1 audit notes flag the payment form', ! empty( $notes['is_payment'] ) && array_key_exists( 'user_management_verified', $notes ) && false === $notes['user_management_verified'] );
}

// --- 2. Coverage audit (registry) --------------------------------------------
$audit = GSWP_Form_Provider_Registry::audit( 'ws-form' );
$chk( '2 audit available and on', ! empty( $audit['available'] ) && ! empty( $audit['on'] ) );
$rows = array();
foreach ( $audit['forms'] as $row ) {
	$rows[ (int) $row['id'] ] = $row;
}
$chk( '2 audit lists the plain form as covered', isset( $rows[ $plain ] ) && ! empty( $rows[ $plain ]['covered'] ) && 'allow' === $rows[ $plain ]['enforcement'] );
if ( $pay ) {
	$chk( '2 audit marks the payment form reject + payment', isset( $rows[ $pay ] ) && 'reject' === $rows[ $pay ]['enforcement'] && ! empty( $rows[ $pay ]['payment'] ) );
}
$chk( '2 audit marks hCaptcha / Turnstile ineligible', isset( $rows[ $hc ], $rows[ $ts ] ) && ! $rows[ $hc ]['eligible'] && ! $rows[ $ts ]['eligible'] );

// --- 3. Injection ------------------------------------------------------------
$fields_plain = apply_filters( 'wsf_submit_hidden_fields', array(), wsf_form_get_object( $plain ) );
$tok = null;
$spent = null;
foreach ( $fields_plain as $row ) {
	if ( GSWP_Provider_WS_Form::TOKEN_FIELD === $row['name'] ) {
		$tok = $row;
	}
	if ( GSWP_Provider_WS_Form::SPENT_FIELD === $row['name'] ) {
		$spent = $row;
	}
}
$chk( '3 token field declared with the bootstrap class', is_array( $tok ) && false !== strpos( $tok['attributes'], 'class="g-recaptcha-response"' ) );
$chk( '3 token field carries action submit', is_array( $tok ) && false !== strpos( $tok['attributes'], 'data-recaptcha-action="submit"' ) );
$chk( '3 spent companion declared and referenced', is_array( $spent ) && is_array( $tok ) && false !== strpos( $tok['attributes'], 'data-gswp-spent-field="' . GSWP_Provider_WS_Form::SPENT_FIELD . '"' ) );
$chk( '3 injection recorded', $provider->last_injection( $plain ) > 0 );
if ( $pay ) {
	$fields_pay = apply_filters( 'wsf_submit_hidden_fields', array(), wsf_form_get_object( $pay ) );
	$pay_action = '';
	foreach ( $fields_pay as $row ) {
		if ( GSWP_Provider_WS_Form::TOKEN_FIELD === $row['name'] && preg_match( '/data-recaptcha-action="([^"]+)"/', $row['attributes'], $m ) ) {
			$pay_action = $m[1];
		}
	}
	$chk( '3 payment token field carries action checkout', 'checkout' === $pay_action, $pay_action );
}
ob_start();
$provider->print_client_data();
$client = ob_get_clean();
$chk( '3 client map printed for rendered forms', false !== strpos( $client, 'window.gswpWsFormData' ) && false !== strpos( $client, GSWP_Provider_WS_Form::TOKEN_FIELD ) );

// --- 4. Standard form: low score is filed as spam ----------------------------
$stub['next'] = array( 'score' => 0.3 );
$mail['attempts'] = 0;
$r = $drive( $plain, array( '_gswp_recaptcha_token' => 'tok-p-low' ) );
$chk( '4 low score: submit status spam', 'spam' === $r['submit']->status, $r['submit']->status );
$chk( '4 spam level pushed to the max', (int) $r['submit']->spam_level >= ( defined( 'WS_FORM_SPAM_LEVEL_MAX' ) ? WS_FORM_SPAM_LEVEL_MAX : 100 ), (string) $r['submit']->spam_level );
$chk( '4 exactly one assessment', 1 === $stub['calls'] );
$chk( '4 spam filing skipped the email action', 0 === $mail['attempts'], (string) $mail['attempts'] );
$last = $provider->last_rejection( $plain );
$chk( '4 coverage report records low score', is_array( $last ) && 'recaptcha_low_score' === $last['reason'], is_array( $last ) ? $last['reason'] : 'none' );

// --- 5. Standard form: passing score submits ---------------------------------
$stub['next'] = array( 'score' => 0.9 );
$mail['attempts'] = 0;
$r = $drive( $plain, array( '_gswp_recaptcha_token' => 'tok-p-ok' ) );
$chk( '5 passing score: submit status publish', 'publish' === $r['submit']->status, $r['submit']->status );
$chk( '5 passing score ran the email action', 1 === $mail['attempts'], (string) $mail['attempts'] );

// --- 6. Missing token, internal exemption, coverage gap ----------------------
$stub['next'] = array( 'score' => 0.9 );
$r = $drive( $plain, array() );
$chk( '6 injected form, no token: filed as spam', 'spam' === $r['submit']->status, $r['submit']->status );
$last = $provider->last_rejection( $plain );
$chk( '6 rejection reason is missing token', is_array( $last ) && 'missing token' === $last['reason'] );

update_option( GSWP_Provider_WS_Form::INTERNAL_OPTION, array( $plain ), false );
$r = $drive( $plain, array() );
$chk( '6 internal form, no token: admitted', 'publish' === $r['submit']->status, $r['submit']->status );
update_option( GSWP_Provider_WS_Form::INTERNAL_OPTION, array(), false );

$gap_seen = 0;
$gap_hook = function () use ( &$gap_seen ) {
	$gap_seen++;
};
add_action( 'gswp_form_coverage_gap', $gap_hook );
$r = $drive( $gap, array() );
remove_action( 'gswp_form_coverage_gap', $gap_hook );
$chk( '6 never-injected form, no token: admitted (coverage gap)', 'publish' === $r['submit']->status, $r['submit']->status );
$chk( '6 coverage gap action fired', 1 === $gap_seen );

// --- 7. Save & Continue is never blocked nor scored --------------------------
$stub['next'] = array( 'score' => 0.1 );
$calls0 = $stub['calls'];
$r = $drive( $save, array(), 'save' );
$chk( '7 plain save: not scored', 0 === $stub['calls'] - $calls0 );
$chk( '7 plain save: not spam', 'spam' !== $r['submit']->status, $r['submit']->status );

// --- 8. Payment init: low score refuses neutrally, no PaymentIntent ----------
if ( $pay ) {
	$creates0 = $stripe['creates'];
	$stub['next'] = array( 'score' => 0.2 );
	$r = $drive( $pay, array(
		'_gswp_recaptcha_token'        => 'tok-s-low',
		'wsf_stripe_elements_mode'     => 'init',
		'wsf_stripe_elements_field_id' => $cc_id,
		'wsf_ecommerce_cart'           => array( 'total' => '40.00' ),
	), 'save' );
	$msg = '';
	foreach ( $r['errors'] as $e ) {
		if ( isset( $e['action'] ) && 'message' === $e['action'] ) {
			$msg = $e['message'];
		}
	}
	$chk( '8 low score: neutral message refusal', '' !== $msg && false === stripos( $msg, 'spam' ), $msg );
	$chk( '8 no actions ran (no submit record)', ! $r['ran'] && empty( $r['submit']->id ) );
	$chk( '8 NO PaymentIntent created', 0 === $stripe['creates'] - $creates0 );
	$last = $provider->last_rejection( $pay );
	$chk( '8 rejection recorded as low score', is_array( $last ) && 'recaptcha_low_score' === $last['reason'], is_array( $last ) ? $last['reason'] : 'none' );
	$chk( '8 failed verdict held for the token', false !== get_transient( GSWP_Provider_WS_Form::PRECHECK_PREFIX . substr( hash( 'sha256', 'tok-s-low' ), 0, 32 ) ) );

	// --- 9. Failed-init re-post: replay the refusal, no second roll ----------
	$calls0 = $stub['calls'];
	$creates0 = $stripe['creates'];
	$stub['next'] = array( 'score' => 0.9 );
	$r = $drive( $pay, array(
		'_gswp_recaptcha_token'        => 'tok-s-fresh',
		'_gswp_wsf_spent'              => 'tok-s-low',
		'wsf_stripe_elements_mode'     => 'init',
		'wsf_stripe_elements_field_id' => $cc_id,
		'wsf_ecommerce_cart'           => array( 'total' => '40.00' ),
	), 'save' );
	$chk( '9 fresh token + spent=refused: refused, 0 Google calls', ! $r['ran'] && 0 === $stub['calls'] - $calls0 );
	$chk( '9 still no PaymentIntent', 0 === $stripe['creates'] - $creates0 );

	// --- 10. Init pass → success pass admits the captured payment ------------
	// The template's amount meta is empty, so the amount is the posted cart total.
	$billing = function () {
		return array( 'regionCode' => 'US', 'postalCode' => '78201' );
	};
	// Stays installed for every payment scenario below: transactionData is only
	// built when a billing address is available, so removing it between passes
	// would silently drop transactionData from the later assertions.
	add_filter( 'gswp_wsf_billing_address', $billing );
	$creates0 = $stripe['creates'];
	$stub['next'] = array( 'score' => 0.9, 'risk' => 0.05 );
	$init = $drive( $pay, array(
		'_gswp_recaptcha_token'        => 'tok-s-ok',
		'wsf_stripe_elements_mode'     => 'init',
		'wsf_stripe_elements_field_id' => $cc_id,
		'wsf_ecommerce_cart'           => array( 'total' => '40.00' ),
	), 'save' );
	$sent = end( $stub['bodies'] );
	$txn  = isset( $sent['event']['transactionData'] ) ? $sent['event']['transactionData'] : null;
	$chk( '10 init: no refusal, actions ran', $init['ran'] );
	$chk( '10 init: exactly one PaymentIntent created', 1 === $stripe['creates'] - $creates0 );
	$pi_id = 'pi_t36_' . $stripe['creates'];
	$chk( '10 init: JS trigger carries the client_secret', isset( $init['complete']['js'][0]['params']['client_secret'] ) && $pi_id . '_secret' === $init['complete']['js'][0]['params']['client_secret'] );
	$chk( '10 cart branch: transactionData.value = cart total (40)', is_array( $txn ) && abs( (float) $txn['value'] - 40.0 ) < 0.001, is_array( $txn ) ? (string) $txn['value'] : '' );
	$chk( '10 cart branch: Stripe charged the same amount (4000 cents)', isset( $stripe['pis'][ $pi_id ] ) && '4000' === (string) $stripe['pis'][ $pi_id ]['amount'], isset( $stripe['pis'][ $pi_id ] ) ? (string) $stripe['pis'][ $pi_id ]['amount'] : '' );
	$chk( '10 currency + billing sent', is_array( $txn ) && 'EUR' === $txn['currencyCode'] && 'US' === $txn['billingAddress']['regionCode'] && '78201' === $txn['billingAddress']['postalCode'] );
	$chk( '10 init verdict bound to the submit hash', false !== get_transient( GSWP_Provider_WS_Form::HASH_PREFIX . substr( hash( 'sha256', $init['submit']->hash ), 0, 32 ) ) );
	$chk( '10 init verdict bound to the PI', false !== get_transient( GSWP_Provider_WS_Form::PI_PREFIX . substr( hash( 'sha256', $pi_id ), 0, 32 ) ) );

	// The browser captured the card between passes: mark the PI succeeded and
	// re-submit as a full submit pass with the same hash and the PI JSON.
	$stripe['pis'][ $pi_id ]['status'] = 'succeeded';
	$calls0 = $stub['calls'];
	$annot0 = count( $stub['annotates'] );
	$succ = $drive( $pay, array(
		'_gswp_recaptcha_token'        => 'tok-s-pass2',
		'wsf_hash'                     => $init['submit']->hash,
		'wsf_stripe_elements_mode'     => 'success',
		'wsf_stripe_elements_field_id' => $cc_id,
		'wsf_stripe_elements_json'     => wp_json_encode( array( 'id' => $pi_id ) ),
		// ws-form-public-ecommerce.js always renders wsf_ecommerce_cart[total]
		// and wsf_ecommerce_status as hidden inputs, so the real client posts the
		// cart on the success pass too. setup_from_post() only reads the
		// ecommerce meta block when wsf_ecommerce_cart is present.
		'wsf_ecommerce_cart'           => array( 'total' => '40.00' ),
		'wsf_ecommerce_transaction_id' => $pi_id,
		'wsf_ecommerce_status'         => 'completed',
	) );
	$chk( '10 success pass: captured payment admitted (publish)', 'publish' === $succ['submit']->status, $succ['submit']->status );
	$chk( '10 success pass: ecommerce_status completed', isset( $succ['submit']->meta['ecommerce_status'] ) && 'completed' === $succ['submit']->meta['ecommerce_status'] );
	$chk( '10 success pass: no second Google assessment', 0 === $stub['calls'] - $calls0 );
	$annot = end( $stub['annotates'] );
	$chk( '10 capture annotated LEGITIMATE / PAYMENT_CAPTURE', count( $stub['annotates'] ) > $annot0 && is_array( $annot ) && 'LEGITIMATE' === $annot['annotation'] && 'PAYMENT_CAPTURE' === $annot['transactionEvent']['eventType'], wp_json_encode( $annot ) );

	// --- 11. Fixed-amount parity: meta amount beats the cart -----------------
	$fr = new WS_Form_Field();
	$fr->id = $cc_id;
	$fo = $fr->db_read( true );
	$fo->meta->action_stripeelements_transaction_amount = '25.00';
	$wr = new WS_Form_Field();
	$wr->id = $cc_id;
	$wr->db_update_from_object( $fo, false, true );
	$reset();
	$creates0 = $stripe['creates'];
	$stub['next'] = array( 'score' => 0.9, 'risk' => 0.05 );
	$init2 = $drive( $pay, array(
		'_gswp_recaptcha_token'        => 'tok-s-fixed',
		'wsf_stripe_elements_mode'     => 'init',
		'wsf_stripe_elements_field_id' => $cc_id,
		'wsf_ecommerce_cart'           => array( 'total' => '99.00' ),
	), 'save' );
	$sent2 = end( $stub['bodies'] );
	$txn2  = isset( $sent2['event']['transactionData'] ) ? $sent2['event']['transactionData'] : null;
	$pi2   = 'pi_t36_' . $stripe['creates'];
	$chk( '11 fixed branch: transactionData.value = meta amount (25), not cart (99)', is_array( $txn2 ) && abs( (float) $txn2['value'] - 25.0 ) < 0.001, is_array( $txn2 ) ? (string) $txn2['value'] : '' );
	$chk( '11 fixed branch: Stripe charged the same amount (2500 cents)', isset( $stripe['pis'][ $pi2 ] ) && '2500' === (string) $stripe['pis'][ $pi2 ]['amount'], isset( $stripe['pis'][ $pi2 ] ) ? (string) $stripe['pis'][ $pi2 ]['amount'] : '' );

	// --- 12. Success pass with no held verdict still admits ------------------
	$stripe['pis'][ $pi2 ]['status'] = 'succeeded';
	delete_transient( GSWP_Provider_WS_Form::HASH_PREFIX . substr( hash( 'sha256', $init2['submit']->hash ), 0, 32 ) );
	delete_transient( GSWP_Provider_WS_Form::PI_PREFIX . substr( hash( 'sha256', $pi2 ), 0, 32 ) );
	$calls0 = $stub['calls'];
	$annot0 = count( $stub['annotates'] );
	$succ2 = $drive( $pay, array(
		'_gswp_recaptcha_token'        => 'tok-s-pass12',
		'wsf_hash'                     => $init2['submit']->hash,
		'wsf_stripe_elements_mode'     => 'success',
		'wsf_stripe_elements_field_id' => $cc_id,
		'wsf_stripe_elements_json'     => wp_json_encode( array( 'id' => $pi2 ) ),
		'wsf_ecommerce_cart'           => array( 'total' => '99.00' ),
		'wsf_ecommerce_transaction_id' => $pi2,
		'wsf_ecommerce_status'         => 'completed',
	) );
	$chk( '12 expired binding: captured payment still admitted', 'publish' === $succ2['submit']->status, $succ2['submit']->status );
	$chk( '12 no assessment on the unbound success pass', 0 === $stub['calls'] - $calls0 );
	$chk( '12 unbound capture is NOT annotated', count( $stub['annotates'] ) === $annot0 );

	// --- 13. Admission policy + transaction risk -----------------------------
	$stub['next'] = array( 'score' => 0.2, 'risk' => 0.1 );
	$r = $drive( $pay, array(
		'_gswp_recaptcha_token'        => 'tok-s-vpn',
		'wsf_stripe_elements_mode'     => 'init',
		'wsf_stripe_elements_field_id' => $cc_id,
		'wsf_ecommerce_cart'           => array( 'total' => '40.00' ),
	), 'save' );
	$chk( '13 low score + transactionRisk 0.10: admitted', $r['ran'] );

	update_option( 'gswp_txn_block', '1' );
	$blocked = 0;
	$block_hook = function () use ( &$blocked ) {
		$blocked++;
	};
	add_action( 'gswp_checkout_blocked', $block_hook );
	$creates0 = $stripe['creates'];
	$stub['next'] = array( 'score' => 0.1, 'risk' => 0.95 );
	$r = $drive( $pay, array(
		'_gswp_recaptcha_token'        => 'tok-s-card',
		'wsf_stripe_elements_mode'     => 'init',
		'wsf_stripe_elements_field_id' => $cc_id,
		'wsf_ecommerce_cart'           => array( 'total' => '40.00' ),
	), 'save' );
	$chk( '13 low score + high risk: refused', ! $r['ran'] );
	$chk( '13 carding attempt created no PaymentIntent', 0 === $stripe['creates'] - $creates0 );
	$last = $provider->last_rejection( $pay );
	$chk( '13 carding refused as low score (parity)', is_array( $last ) && 'recaptcha_low_score' === $last['reason'], is_array( $last ) ? $last['reason'] : 'none' );

	$creates0 = $stripe['creates'];
	$stub['next'] = array( 'score' => 0.9, 'risk' => 0.95 );
	$r = $drive( $pay, array(
		'_gswp_recaptcha_token'        => 'tok-s-risk',
		'wsf_stripe_elements_mode'     => 'init',
		'wsf_stripe_elements_field_id' => $cc_id,
		'wsf_ecommerce_cart'           => array( 'total' => '40.00' ),
	), 'save' );
	remove_action( 'gswp_checkout_blocked', $block_hook );
	update_option( 'gswp_txn_block', '0' );
	$chk( '13 passing score + high risk: refused', ! $r['ran'] );
	$chk( '13 gswp_checkout_blocked fired', 1 === $blocked );
	$chk( '13 risk-blocked attempt created no PaymentIntent', 0 === $stripe['creates'] - $creates0 );
	$last = $provider->last_rejection( $pay );
	$chk( '13 rejection reason transaction risk', is_array( $last ) && 'transaction risk' === $last['reason'], is_array( $last ) ? $last['reason'] : 'none' );
	remove_filter( 'gswp_wsf_billing_address', $billing );
}

// --- 14. Account classification (User Management is source-pending) ----------
// The add-on was not installed for inspection, so classification is supplied
// through the documented filter. This asserts the wiring, not a guessed binding.
$acct_type = '';
$acct_hook = function ( $type, $form_id ) use ( &$acct_type, $plain ) {
	return ( (int) $form_id === (int) $plain && '' !== $acct_type ) ? $acct_type : $type;
};
add_filter( 'gswp_wsf_account_type', $acct_hook, 10, 2 );
$acct_type = 'create';
$reset();
$chk( '14 create classification: strict, action register', $provider->form_is_strict( $plain ) && 'register' === $provider->form_policy( $plain )['action'] );
$stub['next'] = array( 'score' => 0.9 );
$r = $drive( $plain, array() );
$chk( '14 create form, no token: refused (strict)', ! $r['ran'] );
$acct_type = 'update';
$reset();
$chk( '14 update classification: non-strict, action account_update', ! $provider->form_is_strict( $plain ) && 'account_update' === $provider->form_policy( $plain )['action'] );
$r = $drive( $plain, array() );
$chk( '14 update form, no token: filed as spam, never refused', $r['ran'] && 'spam' === $r['submit']->status, $r['submit']->status );
$acct_type = '';
$reset();
remove_filter( 'gswp_wsf_account_type', $acct_hook, 10 );

// --- 15. Native captcha detection / foreign reCAPTCHA ------------------------
$chk( '15 hCaptcha / Turnstile report other', 'other' === $provider->native_captcha_state( $hc ) && 'other' === $provider->native_captcha_state( $ts ) );
$chk( '15 native v2 reCAPTCHA is ineligible', 'v2' === $provider->native_captcha_state( $rc ) && ! $provider->form_is_eligible( $rc ) );
if ( $rc_id ) {
	// Flip the field to v3: replacing WS Form's own v3 is the whole point.
	$fr = new WS_Form_Field();
	$fr->id = $rc_id;
	$fo = $fr->db_read( true );
	$fo->meta->recaptcha_recaptcha_type = 'v3_default';
	$fo->meta->recaptcha_site_key       = '6LcT36t36t36t36t36t36t36t36t36t36';
	$wr = new WS_Form_Field();
	$wr->id = $rc_id;
	$wr->db_update_from_object( $fo, false, true );
	$reset();
	$chk( '15 native v3 reCAPTCHA is eligible', 'v3' === $provider->native_captcha_state( $rc ) && $provider->form_is_eligible( $rc ) );
	$notes = $provider->audit_notes( $rc );
	$chk( '15 audit flags native reCAPTCHA active', ! empty( $notes['native_recaptcha_active'] ) );
	$found = GSWP_Foreign_Recaptcha::discover( true );
	$wsf_found = false;
	foreach ( $found as $rec ) {
		if ( 'WS Form' === $rec['plugin'] ) {
			$wsf_found = true;
		}
	}
	$chk( '15 foreign reCAPTCHA discovery finds the WS Form key', $wsf_found );
}

// --- Cleanup -----------------------------------------------------------------
remove_filter( 'pre_http_request', $http, 10 );
remove_filter( 'pre_wp_mail', $mail_hook, 10 );
foreach ( $created as $fid ) {
	$d = new WS_Form_Form();
	$d->id = $fid;
	$d->db_delete( true );
}
// Delete every submission the run created.
global $wpdb;
$sub_ids = $wpdb->get_col( "SELECT id FROM {$wpdb->prefix}wsf_submit" );
foreach ( (array) $sub_ids as $sid ) {
	try {
		$sd = new WS_Form_Submit();
		$sd->id = (int) $sid;
		$sd->db_delete( true );
	} catch ( Throwable $e ) {
		// Ignore a submission already gone.
	}
}
foreach ( array( 'tok-s-low', 'tok-s-ok', 'tok-s-fixed', 'tok-s-vpn', 'tok-s-card', 'tok-s-risk' ) as $tok ) {
	delete_transient( GSWP_Provider_WS_Form::PRECHECK_PREFIX . substr( hash( 'sha256', $tok ), 0, 32 ) );
}
foreach ( $stripe['pis'] as $id => $pi ) {
	delete_transient( GSWP_Provider_WS_Form::PI_PREFIX . substr( hash( 'sha256', $id ), 0, 32 ) );
}
foreach ( array_unique( $hashes ) as $h ) {
	if ( '' !== $h ) {
		delete_transient( GSWP_Provider_WS_Form::HASH_PREFIX . substr( hash( 'sha256', $h ), 0, 32 ) );
	}
}
// Restore the Stripe add-on to its pre-run (unconfigured) state and assert it.
if ( $stripe_available ) {
	remove_filter( 'wsf_config_field_types', array( $stripe_act, 'config_field_types' ), 10 );
	foreach ( $saved_stripe as $opt => $val ) {
		WS_Form_Common::option_set( $opt, null === $val ? '' : $val );
	}
	$stripe_act->load_config_plugin();
	$chk( 'cleanup: Stripe add-on unconfigured again', ! $stripe_act->configured );
}
foreach ( $saved as $opt => $val ) {
	if ( null === $val ) {
		delete_option( $opt );
	} else {
		update_option( $opt, $val, false );
	}
}
$reset();
$chk( 'cleanup: no fixture forms remain', 0 === count( wsf_form_get_all( false ) ), (string) count( wsf_form_get_all( false ) ) );
// Assert the binding transients are gone too. A leaked hash binding is invisible
// to the form-count check and would silently seed a later run's verdict.
$left = (int) $wpdb->get_var(
	"SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE '%gswp_wsf_pv_%' OR option_name LIKE '%gswp_wsf_hv_%' OR option_name LIKE '%gswp_wsf_pi_%'"
);
$chk( 'cleanup: no verdict bindings left behind', 0 === $left, (string) $left );

printf( "\n%s — %d failure(s).\n", 0 === $fail ? 'ALL PASS' : 'FAILURES', $fail );