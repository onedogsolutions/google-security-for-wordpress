/**
 * Google Security for WordPress — WS Form token coordinator.
 *
 * WHY THIS FILE EXISTS
 *
 * Every other provider renders a hidden token field into the page markup, so
 * the shared footer bootstrap finds it on load and keeps it populated. WS Form
 * does not. Its hidden fields are declared server-side through
 * `wsf_submit_hidden_fields` but only turned into DOM inputs at post time:
 *
 *   public.js form_post()
 *     L3013  trigger(post_mode)                    -> wsf-submit / wsf-save
 *     L3157  form_add_hidden_input(...)            -> the input is CREATED here
 *     L3220  trigger(post_mode + '-before-ajax')   -> wsf-submit-before-ajax
 *     L3223  new FormData(this.form_obj[0])        -> serialized SYNCHRONOUSLY
 *
 * So on a form's first submission the token input does not exist until
 * microseconds before the request body is built. An async execute() cannot
 * land in that window, and the submission would carry an empty token — which
 * on a payment or account form is a hard refusal.
 *
 * THE MECHANISM
 *
 * 1. Pre-create the input in the form canvas as soon as the form renders, with
 *    the same name the server will use. The shared bootstrap then owns it like
 *    any other `.g-recaptcha-response` field: minted on load, refreshed before
 *    expiry, re-minted on refocus and bfcache restore.
 *
 * 2. `form_add_hidden_input` (shared/js/ws-form.js) does NOT add a duplicate
 *    when an input of that name already exists in the canvas — it calls
 *    `obj.val(value)` and returns. The server's value is the empty string, so
 *    post time BLANKS our populated field. We therefore capture the value at
 *    `wsf-{mode}` (fired before the hidden fields are written) and restore it
 *    synchronously at `wsf-{mode}-before-ajax` (after the write, before
 *    FormData). Both are jQuery document events, both run in the same task as
 *    the serialization, so the restore always wins.
 *
 * 3. Veto a submit that would carry a stale or absent token. The only place WS
 *    Form checks whether it may proceed is `form_post_if_validated`:
 *
 *      L2232  this.trigger(post_mode + '-before');
 *      L2235  if(this.form_post_locked) { return; }
 *
 *    so a `wsf-submit-before` handler can hold the post, mint, and release.
 *    The instance comes from `window.wsf_form_instances[instance_id]`, which
 *    the trigger passes as its third argument.
 *
 * SCOPE, DELIBERATELY
 *
 * - The veto binds to `wsf-submit-before` ONLY. Save & Continue posts in
 *   `save` mode and must never be held; the server skips scoring it too.
 * - Stripe's first pass calls `form_post('save', 'stripeelements')` directly,
 *   bypassing form_post_if_validated, so it has no veto point. It needs none:
 *   that pass creates a PaymentIntent without charging, and the server judges
 *   it strictly and refuses neutrally if the token is unusable. The restore in
 *   step 2 covers it, because form_post fires `wsf-save` and
 *   `wsf-save-before-ajax` on every pass.
 * - Minting goes through `window.gswpRecaptcha`, exported by the shared
 *   bootstrap, so there is exactly one minter per field. A second execute()
 *   implementation here could race a stale value over a fresh one.
 *
 * DEGRADATION
 *
 * A reCAPTCHA outage must not strand the visitor at a dead button. When minting
 * fails the veto releases anyway and stops vetoing for 15 seconds; whatever
 * token is in the field goes to the server, which answers with a "try again"
 * message. Same throttle as the WooCommerce and CF7 vetoes.
 */
( function () {
	'use strict';

	var data = window.gswpWsFormData;

	if ( ! data || ! data.tokenName || ! data.forms ) {
		return;
	}

	var tokenName = data.tokenName;
	var spentName = data.spentName || '';
	var actions = data.forms;

	// How long a held post waits for execute() before releasing regardless.
	// grecaptcha.execute() has no timeout of its own, and a promise that never
	// settles would leave form_post_locked true for the life of the page.
	var MINT_TIMEOUT = 8000;
	var VETO_COOLDOWN = 15000;

	var vetoBlockedUntil = 0;

	/**
	 * The shared bootstrap's minter, or null while it is still loading.
	 */
	function recaptcha() {
		return window.gswpRecaptcha || null;
	}

	/**
	 * The wire action for a form id, or '' when we do not cover that form.
	 */
	function actionFor( formId ) {
		var key = String( formId );
		return Object.prototype.hasOwnProperty.call( actions, key ) ? actions[ key ] : '';
	}

	/**
	 * The token input inside a form canvas, or null.
	 */
	function fieldIn( canvas ) {
		if ( ! canvas || ! canvas.length ) {
			return null;
		}
		return canvas.find( 'input[name="' + tokenName + '"]' ).get( 0 ) || null;
	}

	/**
	 * Create the token input before WS Form's first post needs it.
	 *
	 * Idempotent: once the input exists — whether we made it or form_post did —
	 * this does nothing, so the server's attributes are never overwritten.
	 */
	function ensureField( canvas, formId ) {
		var action = actionFor( formId );

		if ( ! action || fieldIn( canvas ) ) {
			return;
		}

		var input = document.createElement( 'input' );
		input.type = 'hidden';
		input.name = tokenName;
		input.className = 'g-recaptcha-response';
		input.setAttribute( 'data-recaptcha-action', action );
		if ( spentName ) {
			input.setAttribute( 'data-gswp-spent-field', spentName );
		}
		canvas.get( 0 ).appendChild( input );

		// The spent companion, so the shared bootstrap's recordSpent() has
		// somewhere to copy the outgoing token even on a form's first post.
		if ( spentName && ! canvas.find( 'input[name="' + spentName + '"]' ).length ) {
			var spent = document.createElement( 'input' );
			spent.type = 'hidden';
			spent.name = spentName;
			canvas.get( 0 ).appendChild( spent );
		}

		// The shared bootstrap watches for added .g-recaptcha-response nodes and
		// queues a refresh, so this field is minted without a second code path.
		var client = recaptcha();
		if ( client ) {
			client.refresh();
		}
	}

	/**
	 * Pre-create the field in every WS Form canvas we cover.
	 *
	 * `.wsf-form-canvas[data-id]` is the server-rendered markup
	 * (public/class-ws-form-public.php L2622/L2634), so this works before WS
	 * Form's own JS has run. The canvas is either the <form> itself or an
	 * element inside it (shared/js/ws-form.js render() L351-376), so an input
	 * appended to it is always inside the form tag FormData is built from.
	 */
	function ensureAll() {
		if ( ! window.jQuery ) {
			return;
		}
		window.jQuery( '.wsf-form-canvas[data-id]' ).each( function () {
			var canvas = window.jQuery( this );
			ensureField( canvas, canvas.attr( 'data-id' ) );
		} );
	}

	/**
	 * Bind the jQuery document events WS Form triggers.
	 *
	 * Event names are `wsf-` + slug, NOT `wsft-`: see
	 * $.WS_Form.prototype.trigger (public.js L492). Arguments are
	 * [form, form_id, form_instance_id, form_obj, form_canvas_obj, group_index].
	 */
	function bind( $ ) {
		// Step 2a: capture the live token before form_post writes the hidden
		// fields. Fires for submit, save and action modes, so it covers both
		// Stripe passes and Save & Continue alike.
		$( document ).on( 'wsf-submit wsf-save wsf-action', function ( e, form, formId, instanceId, formObj, canvas ) {
			var input = fieldIn( canvas );
			if ( input && input.value ) {
				$( canvas ).data( 'gswpToken', input.value );
			}
		} );

		// Step 2b: restore it after the write, before FormData. Synchronous.
		$( document ).on(
			'wsf-submit-before-ajax wsf-save-before-ajax wsf-action-before-ajax',
			function ( e, form, formId, instanceId, formObj, canvas ) {
				ensureField( canvas, formId );

				var input = fieldIn( canvas );
				if ( ! input || input.value ) {
					return;
				}

				var held = $( canvas ).data( 'gswpToken' );
				if ( held ) {
					input.value = held;
				}
			}
		);

		// Step 3: hold a submit that would carry an unusable token.
		$( document ).on( 'wsf-submit-before', function ( e, form, formId, instanceId, formObj, canvas ) {
			var instances = window.wsf_form_instances;
			var instance = instances ? instances[ instanceId ] : null;
			var client = recaptcha();

			if ( ! instance || ! client || ! client.ready() ) {
				return;
			}

			ensureField( canvas, formId );

			var input = fieldIn( canvas );
			if ( ! input ) {
				return;
			}

			if ( input.value && ! client.stale( input ) ) {
				return;
			}

			if ( Date.now() < vetoBlockedUntil ) {
				return;
			}

			// form_post_if_validated returns immediately when this is true.
			// We set the flag directly rather than calling form_post_lock(),
			// which would also disable the submit buttons and add a lock class
			// the visitor would see flash on every submission. Because no class
			// is added, form_post_unlock() would early-return and never clear
			// the flag — so release() below is the only thing that clears it,
			// and the timeout guarantees release() runs.
			instance.form_post_locked = true;

			var released = false;
			var release = function () {
				if ( released ) {
					return;
				}
				released = true;
				instance.form_post_locked = false;
				formObj.trigger( 'submit' );
			};

			var timer = window.setTimeout( function () {
				vetoBlockedUntil = Date.now() + VETO_COOLDOWN;
				release();
			}, MINT_TIMEOUT );

			var settle = function ( failed ) {
				window.clearTimeout( timer );
				if ( failed ) {
					vetoBlockedUntil = Date.now() + VETO_COOLDOWN;
				}
				release();
			};

			client.mint( input ).then(
				function () {
					settle( false );
				},
				function () {
					settle( true );
				}
			);
		} );

		// A completed submission spent the token. The shared bootstrap's
		// capture-phase submit listener already re-mints for forms whose field
		// existed at submit time, but a vetoed-then-released submit is
		// re-dispatched through jQuery and never reaches that native listener.
		// Re-mint here so the next attempt is not carrying a spent value.
		$( document ).on( 'wsf-submit-complete wsf-save-complete', function ( e, form, formId, instanceId, formObj, canvas ) {
			var client = recaptcha();
			var input = fieldIn( canvas );
			if ( client && input ) {
				client.mint( input ).then( function () {}, function () {} );
			}
		} );
	}

	function start() {
		if ( ! window.jQuery ) {
			return;
		}

		bind( window.jQuery );
		ensureAll();

		// WS Form renders on jQuery ready and re-renders canvases injected later
		// (popups, AJAX-loaded pages, repeatable sections).
		window.jQuery( ensureAll );

		if ( window.MutationObserver ) {
			var pending = null;
			var observer = new window.MutationObserver( function () {
				if ( pending ) {
					return;
				}
				pending = window.setTimeout( function () {
					pending = null;
					ensureAll();
				}, 200 );
			} );
			observer.observe( document.body, { childList: true, subtree: true } );
		}
	}

	if ( 'loading' === document.readyState ) {
		document.addEventListener( 'DOMContentLoaded', start );
	} else {
		start();
	}
}() );