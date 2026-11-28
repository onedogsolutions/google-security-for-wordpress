# Phase 0 Audit — WS Form PRO 1.12.3 + Stripe Elements 1.5.8 (source-verified)

Inspected live on test.onedog.solutions (WP 7.1.5, PHP 8.3.37) via Novamira
`execute-php` / `read-file`. Sources cached under `/tmp/wsf-src/`. Every binding
below was read from installed plugin source, not guessed. Line numbers refer to
the installed versions above.

## Corrections to the incoming plan

- The JS event prefix is **`wsf-`**, not `wsft-`. `$.WS_Form.prototype.trigger`
  (public/js/ws-form-public.js L492) fires `$(document).trigger('wsf-' + slug,
  [form, form_id, form_instance_id, form_obj, form_canvas_obj, group_index])`.
  Legacy per-form/per-instance events fire on `window` as
  `wsf-{slug}-form-{id}` / `wsf-{slug}-instance-{instance_id}`.
- `wsf_option_get()` and `wsf_currency_default()` do not exist. The option API is
  `WS_Form_Common::option_get( $key, $default )` reading `wp_options['ws_form']`.
- There is no `WS_Form_User` or `WS_Form_Stripe` class. The Stripe add-on class is
  `WS_Form_Action_Stripe_Elements` (action id `stripeelements`).
- `GSWP_Form_Provider` is an **interface** — the provider `implements`, not extends.
- Stripe's pre-check pass uses **`post_mode = 'save'`**, the same mode as
  Save & Continue. The two are distinguished by the `wsf_stripe_elements_mode`
  query var (`init`/`success`/`error`), not by post_mode alone.

## Data model & APIs (verified present)

- Functions: `wsf_form_get_all`, `wsf_form_get_object`, `wsf_submit_note_add`,
  `wsf_submit_notes_get`, `wsf_submit_get_value`.
- `WS_Form_Common`: `option_get`, `get_object_meta_value`, `get_fields_from_form`,
  `get_query_var_nonce`, `check_submit_hash` (all confirmed via method_exists).
- `WS_Form_Submit`: public `spam_level`, `post_mode`, `hash`, `id`, `form_id`,
  `meta`, `error_validation_actions`, `actions_stopped`, `status`;
  `db_read_by_hash()`, `db_update()`. No `get_value` method (use the function).
- Form actions live in form meta **`action`** as a data grid:
  `groups[0]->rows[].data[1]` is JSON `{id, meta, events, priority, row_index}`;
  rows with non-empty `disabled` are skipped
  (`WS_Form_Action::get_form_actions`, core/class-ws-form-action.php L388).
- Fields: `$form->groups[].sections[].fields[]` with `->type` and `->meta`.
  Captcha field types: `recaptcha`, `hcaptcha`, `turnstile`, `captchafox`.
- Global captcha options (includes/class-ws-form-config-option.php):
  `recaptcha_site_key`, `recaptcha_secret_key`, `recaptcha_recaptcha_type`
  (`v2_default` | `v2_invisible` | `v3_default`). Test site: all empty, type
  `v2_default`, currency `USD`.
- Per-field reCAPTCHA meta (includes/class-ws-form-config.php, confirmed by
  migrate/gravity_forms.php destinations): `recaptcha_site_key`,
  `recaptcha_secret_key`, `recaptcha_recaptcha_type` (mask
  `data-recaptcha-type="#value"`, default falls back to the global option),
  `recaptcha_theme`, `recaptcha_badge`.

## Server submit lifecycle (core/class-ws-form-submit.php)

1. L2358: `wsf_hash` query var → `db_read_by_hash()` reuses the existing submit
   record across passes; **resets `spam_level = null`, `actions_stopped = false`
   and clears meta** (except keys kept by `wsf_submit_clear_meta_filter_keys`).
   The hash is therefore a stable client-correlation key for two-pass replay.
2. L2478: `post_mode` from `wsf_post_mode`, must be `submit|save|action` else 403.
3. Per-field captcha verification inside `setup_from_post_section()` (L2879+),
   **only when `post_mode === 'submit'`**. reCAPTCHA token POST key is literally
   `g-recaptcha-response` (`WS_FORM_RECAPTCHA_QUERY_VAR`); endpoint
   `https://www.google.com/recaptcha/api/siteverify`; secret = field meta
   `recaptcha_secret_key` falling back to global option. Failure adds a field
   validation error (so `wsf_submit_spam_check` will not fire).
   Native v3 score → `spam_level = (1 - score) * 100` (L4273,
   `WS_FORM_SPAM_LEVEL_MAX = 100` defined in ws-form.php).
4. L2554: `apply_filters('wsf_submit_validate', $error_validation_actions,
   $post_mode, $submit)` — fires for **all** post modes.
5. L2563: `apply_filters('wsf_submit_spam_check', $spam_level, $form_object,
   $submit)` — fires only for `submit|save` **and zero validation errors**.
   This is the clean spam-filing channel: return 100 to file as spam.
6. L2649–2680: e-commerce meta copied from query vars `wsf_ecommerce_cart`
   (array incl. `total`), `wsf_ecommerce_transaction_id`,
   `wsf_ecommerce_transaction` (JSON), `wsf_ecommerce_status`,
   `wsf_ecommerce_payment_method`.

## Action engine & spam filing (core/class-ws-form-action.php)

- L63: `self::$spam_level = $submit->spam_level` (static, read by database action).
- L112: `$spam_threshold = absint(form meta 'spam_threshold', default 50)`.
- L128: `$spam_detected = (spam_level >= threshold) || ($submit->actions_stopped === true)`.
- L134: when spam detected, **every non-database action is skipped**. The
  `self::error('Spam detected')` block at L180 is unreachable dead code (the
  identical condition already `continue`d at L134), so spam filing is silent:
  the AJAX response carries no errors and the client shows success. Verified by
  reading both conditions; to be re-confirmed by live harness 36.
- Database action (actions/class-ws-form-action-database.php L86–98):
  `post_mode submit` → `status = 'publish'`; spam detected → `status = 'spam'`;
  then `db_create()` / `db_update()`.
- **`wsf_action_post_do`** filter (L120):
  `apply_filters('wsf_action_post_do', true, $form, $submit, $row_id_filter,
  $database_only, $config)` — per-action gate. Returning false skips that
  action cleanly. This is GSWP's neutral payment-refusal lever.
- `wsf_actions_post_{post_mode}` filter `($actions, $form, $submit)` — how the
  Stripe add-on injects itself.
- An action returning `'halt'` stops all further actions.
- Completion: `do_action($complete_action, ['logs','errors','js'])` →
  `wsf_actions_post_complete` (api-submit.php hooks at priority 10) →
  `api_post_complete()` builds JSON (`count`, durations, `post_mode`, optional
  `js`, `errors`) → `do_action('wsf_submit_post_complete', $submit)` (L208) →
  response. GSWP can hook `wsf_actions_post_complete` at priority 5 to read the
  Stripe `client_secret` JS trigger during the init pass.
- `wsf_submit_status` fires as `do_action($submit->id, $status)` from
  `db_update_status()` (submit.php L1518).

## Stripe Elements add-on (ws-form-stripe-elements.php, 1.5.8)

- Class `WS_Form_Action_Stripe_Elements extends WS_Form_Action`; id
  `stripeelements`; events `['submit']`; priority 10; `database_required = true`;
  `multiple = true`. Field types `stri_el_cc` (card) and `stri_el_checkout`
  (pay button).
- Field meta: `action_stripeelements_transaction_type`
  (`''` one-time | `subscription` | `subscription_price_data` | `setup_intent`),
  `_transaction_amount` (`''`/`#ecommerce_cart_total` → `wsf_ecommerce_cart['total']`,
  else fixed float), `_transaction_currency` (fallback `option_get('currency','USD')`),
  `_customer_create`, `_transaction_zero` (`''` | `message` | client `submit`),
  `_transaction_description`.
- **Two-pass one-time flow:**
  1. Pay button click (js `[data-wsf-stripe-submit]`) sets hidden mode input
     `init` → `ws_form.form_post('save', 'stripeelements')` — **post_mode save**.
     `actions_post_save` strips all actions except database (forced to `save`)
     + stripe init. `payment_intent()` creates the PI via
     `POST v1/payment_intents` (amount × 100 — assumes 2-decimal currency) and
     returns a JS trigger `action_stripeelements_confirm_card_payment`
     `{client_secret}`. No charge yet.
  2. Client `stripe.confirmCardPayment(client_secret)` — **the charge happens
     here, client-side, between passes**. On success sets mode `success` and
     `wsf_stripe_elements_json` = paymentIntent JSON, then
     `ws_form.form_obj.submit()` → full **submit** pass.
     `actions_post_submit` appends stripe success; `payment_success()` re-fetches
     the PI from `GET v1/payment_intents/{id}`, **requires `status ===
     'succeeded'`**, then writes submit meta `ecommerce_transaction_id` = PI id,
     `ecommerce_transaction` = JSON `{environment, amount(/100), id,
     transaction:[PI], customer_id}`, `ecommerce_status = 'completed'`.
- Query vars: `wsf_stripe_elements_mode` (`init|success|error`),
  `wsf_stripe_elements_field_id`, `wsf_stripe_elements_json`,
  `wsf_stripe_elements_token` (subscription/setup intents).
- Subscription / setup-intent flows also init via `form_post('save')` and
  finalize via `form_obj.submit()`; subscription success writes
  `ecommerce_transaction_id` = subscription id, `ecommerce_status = 'active'`.
- **Implication:** carding must be refused on the init (save) pass, before PI
  creation / client confirmation. Refusing on the final submit pass is too late —
  money has already moved. The final pass replays the init verdict bound to the
  submit hash (and cross-checked against the PI id in `wsf_stripe_elements_json`),
  because the hash reuse resets `spam_level` and the token is single-use.

## Client lifecycle (public/js/ws-form-public.js, shared/js/ws-form.js, captcha.js)

- Submit path: jQuery `form.on('submit')` → `preventDefault + stopPropagation` →
  `form_post_if_validated('submit')` → trigger `wsf-submit-before` →
  **`if (this.form_post_locked) return;`** (L2235 — the veto lever) → client
  validation → native captcha execute if present → `form_post('submit')`.
- `form_post(mode)` (L3004): trigger `wsf-{mode}` → adds hidden inputs
  (`wsf_form_id`, `wsf_hash`, nonce, `wsf_post_mode`, …) → adds
  `form.submit_hidden_fields` (from the `wsf_submit_hidden_fields` filter) via
  `form_add_hidden_input` → trigger **`wsf-{mode}-before-ajax`** (L3220) →
  `new FormData(form)` (L3223) → AJAX POST.
- `form_add_hidden_input` (shared/js/ws-form.js): appends a real DOM
  `<input type="hidden">` to the form canvas; **if an input with the same name
  exists it only sets its value**; `attributes` is a raw HTML attribute string.
  So GSWP can pass `class="g-recaptcha-response" data-recaptcha-action="…"
  data-gswp-spent-field="…"` through `wsf_submit_hidden_fields`.
- **The token input only exists in the DOM during `form_post`.** The shared
  loader's periodic refresh cannot see it; the value must be filled from the
  loader's cached token in a `wsf-{mode}-before-ajax` handler (fires after the
  hidden inputs are added, before FormData is built). Do NOT pre-inject a DOM
  input with the same name — `form_add_hidden_input` would overwrite its value
  with the server-supplied empty string.
- Fresh-token veto: hook jQuery `wsf-submit-before`; if the cached token is
  stale, set `form_post_locked` (via `form_post_lock()`), fetch a fresh token,
  unlock and re-call `form_post_if_validated('submit')`. A native capture-phase
  submit listener is NOT sufficient: Stripe's `form_obj.submit()` is jQuery
  `.submit()` (simulated, no native capture phase). The save/init path calls
  `form_post('save')` directly (no lock check) — covered by before-ajax fill +
  strict server verification + the loader's background refresh.
- Response handling (L3248+): `errors[]` → error messages + `wsf-submit-error`,
  no reload; no errors → `wsf-submit-success` + form reload (`submit_reload`
  default true). Captchas reset on submit responses (not on save — deliberate,
  "can break immediate resubmits such as Stripe").
- Native reCAPTCHA loader (captcha.js L32–52): jQuery-injected
  `<script src="https://www.google.com/recaptcha/api.js?onload=wsf_recaptcha_onload&render={key|explicit}">`
  appended to `body` **only if `!window.grecaptcha`**. Not wp_enqueue'd, so
  GSWP's conflict guard cannot suppress it; coexistence works by GSWP loading
  grecaptcha first (WS Form then skips its own injection).
- Native v3 execute (captcha.js L456): `grecaptcha.execute(site_key, {action})`
  → `$('[name="g-recaptcha-response"]').val(token)` → `form_post('submit')`.
  Default action when field meta empty: `ws_form_loaded_#form_id`.

## Injection channel (core/class-ws-form-form.php L801–854)

`apply_filters('wsf_submit_hidden_fields', array(), $form_object)` — each row
`{name, value, type: 'string'|'local_storage', id?, attributes?}`; stored on
`$form_object->submit_hidden_fields` and rendered client-side at post time.
This is the primary (and only needed) injection hook; no markup filter required.

## Foreign reCAPTCHA detection

- `wp_options['ws_form']` is NOT matched by GSWP's `%recaptcha%`/`%captcha%`
  LIKE scan → a dedicated WS Form reader is required in
  `GSWP_Foreign_Recaptcha`: global `recaptcha_site_key` (+ type), plus per-field
  `recaptcha_site_key` / `recaptcha_recaptcha_type` from form definitions.

## Source-pending (add-ons NOT installed on the test site)

- **User Management** — account create/update action id and feed meta unknown.
  Classification must ship with a `gswp_wsf_account_type` filter override and a
  password-field heuristic; the action-id binding stays UNVERIFIED until the
  add-on is inspected. Do not guess keys.
- **PayPal Checkout, Authorize.Net, Mollie, ConvesioPay** — payment action ids
  unknown. Only `stripeelements` is verified. Payment detection ships with a
  filterable action-id list; additional ids marked source-pending in STATE.md.

## GSWP internal contract (Phase 0a, verified in repo)

- Registry option `gswp_provider_ws_form_enabled` (dashes→underscores), default
  `'0'`; holdback list `migrates_by_default()` must include `'ws-form'`.
- Provider implements the `GSWP_Form_Provider` interface; optional audit hooks
  `form_policy`, `last_rejection`, `form_is_internal`, `audit_notes`.
- CF7 provider is the closest template (token/spent fields, precheck + PI
  transients, neutral refusal, `PAYMENT_CAPTURE` annotation, spam filing).
- REST: add `threshold_wsf_*` to the whitelist + payload, `wsf_internal_forms`,
  provider toggle flows through the generic `provider_enabled` map.
- Loader: WS Form coordination via jQuery `wsf-*` document events (see above).

## Phase 1/2 follow-up probes (11–13, Novamira 2.0.0)

CLI note: the Novamira plugin on One Dog Testing is now **2.0.0** and abilities
are namespaced — `execute-php` is `novamira/execute-php`. The bare name returns
`ability_not_found`. Discover with `novamira --site <name> discover --json`.

### CORRECTION — `get_fields_from_form()` has a form-agnostic static cache

`includes/class-ws-form-common.php`:

```php
public static $fields = false;
public static function get_fields_from_form($form_object, $no_cache = false, ...) {
    if(!$no_cache && (self::$fields !== false)) { return self::$fields; }
    ...
    self::$fields = $fields;
}
```

`self::$fields` is **never reset** anywhere in the file (verified: zero
occurrences of `self::$fields = false` outside the declaration). The cache is
keyed by nothing, so a second call for a *different* form returns the first
form's fields. The coverage audit walks every form in one request, so the
provider MUST pass `$no_cache = true` and keep its own per-form memo.
Fixed in `GSWP_Provider_WS_Form::fields()`.

`get_object_meta_value($object, $meta_key, $default_value = '')` is a plain
`$object->meta->{$meta_key}` read with no cache — safe to call per form.

### Action-row parsing confirmed against core

`WS_Form_Action::get_form_actions()` (action.php L388–500) additionally:

- skips a row unless `count($row->data) === 2` (`[label, config_json]`);
- skips ids absent from **`public static WS_Form_Action::$actions`** — so a
  form left behind by a deactivated add-on runs no payment action. The
  provider mirrors this via `action_is_registered()`, treating an *empty*
  registry as "engine not booted" and staying pessimistic.

### ENVIRONMENT — the test site has ZERO WS Form forms

`wsf_form_get_all(true)` → 0 and `wsf_form_get_all(false)` → 0. WS Form PRO
1.12.3 and Stripe Elements 1.5.8 are active but no form has ever been created.

Consequence: `tests/manual/36-ws-form.php` cannot be a read-only discovery
suite like chunks 11–19. It must **build its own fixtures** and remove them:

- `WS_Form_Form::db_create()` (requires the `create_form` capability — the
  Novamira connection is user ID 1, so it holds it), then
  `db_update_from_object($form_object, $full, $new, $replace_meta)` and a
  `status = 'publish'` write.
- Action rows are added through
  `WS_Form_Action::update_form_action($row_id, $action_id, $lookups, $config)`
  (action.php L1945), which writes the same data-grid shape the provider reads.
- Every fixture must be tagged and torn down so the suite is reversible.

Until fixtures exist, no live claim about WS Form classification, injection or
enforcement can be made — the source bindings above are verified, the runtime
behaviour is not.

## Phase 3/4 bindings verified (probes 14–16 + source reads)

### The hidden-field write BLANKS a pre-populated token input

`shared/js/ws-form.js` `form_add_hidden_input(name, value, ...)`:

```js
var obj = $('input[name="' + this.esc_selector(name) + '"]', this.form_canvas_obj);
if(obj.length && (name.indexOf('[]') === -1)) { obj.val(value); return; }
```

So a field pre-created client-side is found and its value replaced with the
server's row value — the empty string. Hidden inputs are **never removed** after
a post (only `wsf_actions_run[]` is), so the field persists across attempts.

Consequence, and the reason `assets/js/gswp-ws-form.js` exists: the coordinator
pre-creates the input in `.wsf-form-canvas[data-id]` (server-rendered markup,
public.php L2622/L2634) so the shared bootstrap keeps it minted, captures its
value at `wsf-{mode}` (public.js L3013, before the write) and restores it
synchronously at `wsf-{mode}-before-ajax` (L3220, after the write, before
`new FormData` at L3223).

### The veto point

`form_post_if_validated` (public.js L2229):

```js
this.trigger(post_mode + '-before');
if(this.form_post_locked) { return; }
```

`wsf-submit-before` is therefore the only place a post can be held. The instance
is reachable as `window.wsf_form_instances[instance_id]` (public.js L4920); the
trigger passes `form_instance_id` as its third argument (L496).

Setting `form_post_locked` directly (rather than calling `form_post_lock()`)
avoids disabling the submit buttons, but `form_post_unlock()` early-returns when
the lock class is absent — so the coordinator must clear the flag itself, with a
timeout so a never-settling execute() cannot leave the form locked.

Stripe's init pass calls `form_post('save','stripeelements')` directly and has
no veto point; it needs none, because it creates a PaymentIntent without
charging and the server judges it strictly.

### Save & Continue vs Stripe init — the add-on's own gate

`stripe.php actions_post_save()` L324–330 returns the action list untouched when
`wsf_stripe_elements_mode` is empty; otherwise it strips everything but the
database action and appends the Stripe action. `actions_post_submit()` L370+
prepends the Stripe action on submit when the mode is non-empty.

So `post_mode === 'save' && mode === ''` provably runs no payment action, and a
non-empty mode provably does — even when the mode input still holds `init` from
an earlier failed attempt. The provider uses exactly this discriminator.

`stripe.js click()` L357 sets mode `init` BEFORE validating, then calls
`form_obj.submit()` when the form is invalid or the total is zero — so a
payment form can legitimately arrive as `post_mode='submit'` with mode `init`.
That path is scored strictly, which is correct: it runs the submit actions.

### PAYMENT_CAPTURE must not trust `ecommerce_status`

`submit.php` L2670/L2676 seed `$submit->meta['ecommerce_transaction_id']` and
`['ecommerce_status']` from the CLIENT query vars `wsf_ecommerce_transaction_id`
/ `wsf_ecommerce_status`. The Stripe add-on overwrites them server-side only
after re-fetching the intent and requiring `status === 'succeeded'`
(stripe.php L674–708). A request that skipped the action still carries whatever
the visitor posted.

The provider therefore annotates only when the transaction id equals a
PaymentIntent id it bound itself from the add-on's server-generated
`client_secret` during an admitted init pass (`verified_pi`). Subscriptions
report the subscription id instead (stripe.php L1402) and are deliberately not
annotated rather than mapped by guesswork.

### Neutral refusal channel confirmed

`filter_validate` (submit.php L3349) diffs the returned array against the old
one and accepts `array('action'=>'message','message'=>...)`.
`api_validation_error_process` (api-submit.php L522) turns each into a JS
message action and returns early — its own comment: *"No actions should be run,
so just return the submit JSON response."*
