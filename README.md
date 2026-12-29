# Google Security for WordPress 🛡️

[![WordPress](https://img.shields.io/badge/WordPress-5.8+-blue.svg)](https://wordpress.org/)
[![License](https://img.shields.io/badge/License-GPLv2+-blue.svg)](https://www.gnu.org/licenses/gpl-2.0.html)
[![MainWP Compatible](https://img.shields.io/badge/MainWP-Compatible-brightgreen.svg)](https://mainwp.com/)

**Google Security for WordPress** by [One Dog Solutions](https://github.com/onedogsolutions) is a comprehensive security suite that combines Google reCAPTCHA v3 / reCAPTCHA Enterprise scoring with TOTP two-factor authentication, leaked-password defense, admin alerts, and opt-in core hardening.

It protects login, registration, password-reset, comment and checkout surfaces across WordPress core, WooCommerce and major form plugins, and integrates directly with **MainWP** for centralized multi-site management.

---

## ✨ Key Features & Protection

### 1. Bot Protection — reCAPTCHA v3 & Enterprise Fraud Defense
* **Score-based bot blocking:** Configurable 0.0–1.0 thresholds per surface on the WordPress core login, registration and lost-password screens, WooCommerce login/registration/checkout, native comments, and Gravity Forms, Fluent Forms, Contact Form 7, WS Form, Beaver Builder (core login/contact/subscribe), PowerPack (login/contact/subscribe) and Login/Signup Popup (Xootix) forms.
* **Two key modes:** Classic reCAPTCHA v3 (site key + secret) or reCAPTCHA Enterprise (site key + GCP project ID + API key). Enterprise adds **Account Defender** (interprets Google's per-login account labels, optional step-up challenge and signup/lost-password blocking) and **Transaction Defense** (annotates WooCommerce orders with the checkout outcome, optional high-risk block).
* **Intentionally targeted loading:** The reCAPTCHA script is only loaded on pages where this plugin actually renders a protected form or token field. Pages without a protected form load nothing. The loader is fetched async and deduplicated to one tag per site key per page, even when other plugins also use reCAPTCHA.
* **Deliberate fail-open on configuration errors:** If a verification call fails because of *your* credentials (bad secret/API key, wrong project, API disabled, quota), submissions are allowed through rather than blocking every visitor, and the condition is surfaced as an admin notice and in the `diagnose` endpoint. Failures of the token itself (invalid, expired, replayed, wrong action/hostname) always fail closed. A `gswp_fail_open_on_config_error` filter switches the fail-open behavior to strict.

### 2. Two-Factor Authentication (Google Authenticator-Compatible TOTP)
* **Role-based enforcement:** Enforce TOTP for selected user roles (including custom roles), with an enrolment grace period, role-based rollout, and site-origin binding so a database clone cannot replay enrolments.
* **Non-production bypass:** Hosts declared non-production — core's `WP_ENVIRONMENT_TYPE` (wp-config) or listed hostname patterns — skip the code challenge, the forced-enrolment redirect, and the application-password block, with enrolments kept intact. The posture is always logged and shown as a persistent admin notice while active, patterns matching the current host are refused unless explicitly confirmed, and the settings route reports the computed site origin and live bypass state.
* **Encrypted secrets & trusted devices:** TOTP secrets are encrypted at rest (versioned envelope; Sodium secretbox with an AES-256-GCM fallback; legacy plaintext is migrated lazily). Backup codes are stored password-hashed. "Trusted device" cookies are random tokens verified against HMAC-stored records, httpOnly.
* **Application passwords are opt-in to block:** By default, application-password authentication (REST API) for 2FA-enrolled users is *not* challenged — that is the shipped default, because blocking it breaks many integrations. Enabling "Block application passwords for enforced roles" makes app-password auth fail for users in enforced roles, with per-account exemptions. XML-RPC username/password logins for enrolled users are always refused.

### 3. Password Defense (Leaked-Credential Detection)
* **Blind password checking:** Checks submitted credentials against Google's breached-credential database using the blind-password-check protocol: the username+password pair is encrypted with a per-request elliptic-curve blinding key before it leaves your server; Google sees only blinded data, and your server makes the match decision locally. Requires reCAPTCHA Enterprise and a GMP or BCMath PHP extension; disabled by default.
* **Login & password-change checks:** Applies at login (optionally blocking leaked pairs or forcing a reset) and when new passwords are chosen, with optional breach alerts.

### 4. Core WordPress Hardening
All four switches are opt-in and off by default. Settings live under Settings → Google Security ("Core Hardening" card) and on the plugin's REST settings route. Nothing changes until you turn something on; defaults preserve exactly the pre-2.33 behavior.

* **XML-RPC posture:** *Off* (unchanged), *Block* (the `xmlrpc_enabled` filter is disabled and the XML-RPC method list is emptied, so `xmlrpc.php` refuses every method with an XML-RPC fault — core's "services disabled" behavior), or *Disable* (XML-RPC requests are additionally answered with HTTP 403 during early bootstrap, before any XML-RPC method is dispatched). Breaking-change warning: this stops Jetpack connections, the WordPress mobile apps, XML-RPC application-password auth, and pingbacks/trackbacks.
* **User-enumeration closure:** Every user without the `list_users` capability — logged-out visitors *and* logged-in subscribers — receives 403 on `/wp-json/wp/v2/users` (the collection and the single-user route `/wp-json/wp/v2/users/{id}`, which leaks the same data), and a 404 response for author archives (`?author=1`, `?author_name=…`) when logged out. Logged-in users with the `list_users` capability are never affected, and authors keep full access to their own content through the posts routes. Warning: front-end author archive pages also render as 404 for logged-out visitors, and subscriber-authenticated front-end code that resolves display names through the users route is refused — turn this off if you rely on either.
* **Header hygiene (front end only):** Removes the generator meta tag (including the feed generator), the RSD link, the wlwmanifest link, the shortlink tag and `Link` header, and the `X-Pingback` response header. Admin screens are untouched.
* **File-editor lock:** Defines `DISALLOW_FILE_EDIT` (hiding Appearance → Theme File Editor and the plugin editor) at `plugins_loaded`. If wp-config.php or another plugin already defines the constant, that value is always respected — this switch never overrides it.
* **Constants & filters:** All four can be enforced network-wide by defining `GSWP_XMLRPC_MODE`, `GSWP_BLOCK_USER_ENUMERATION`, `GSWP_HEADER_HYGIENE` or `GSWP_LOCK_FILE_EDITOR` in wp-config.php or a mu-plugin (constant beats the stored option), or pinned via the matching `gswp_hardening_*` filters, which have the final say.

### 5. Admin Email Alerts
* **Event notifications:** Email alerts for Account Defender suspicious admin logins and suspicious registrations, high-risk blocked checkouts, and leaked-credential hits, with per-event dedupe and an hourly circuit breaker. Delivery is immediate or as an hourly/daily digest. Disabled by default.

### 6. MainWP Integration
* **Child-side settings bridge:** This plugin ships the *child* side of a settings bridge: the connected MainWP dashboard's companion extension can read this plugin's settings and write updated settings through MainWP Child's RSA-signed `extra_execution` channel, after MainWP Child's own signature authentication. Writes run through the same validation as the REST route. It is scoped to this plugin's own settings only — it is not a general "rule sync" or remote-execution surface, and the plugin has no mechanism to push arbitrary rules or policies to child sites.

### 7. REST API & CDN Handling
* **REST endpoints:** `GET/POST /wp-json/gswp/v1/settings`, `POST /wp-json/gswp/v1/diagnose` (live credential/connectivity/payload diagnostics) and `POST /wp-json/gswp/v1/refresh-cdn-ips` — all `manage_options`-only.
* **Trusted proxy resolution:** Optional "trusted proxy" client-IP resolution with known Cloudflare/QUIC.cloud edge ranges (off by default) so Google receives the visitor's real address behind a CDN.

### 8. Uninstall Behavior
* **Full cleanup by default:** Deleting the plugin removes all of its data: every `gswp_` option (including reCAPTCHA keys and the capped log tail), transients, user meta (2FA state) and cron hooks, site by site on multisite. To delete while keeping data for a later reinstall, set the `gswp_uninstall_keep_data` option (or the matching REST field) to `1` first — uninstall then leaves everything untouched.

### 9. What This Plugin Does Not Do
* **Out of scope:** No login throttling or IP lockouts (reCAPTCHA scoring is the bot gate), no Google Sign-In or One Tap login, no Safe Browsing / Web Risk or site reputation scanning, no malware scanning or firewall, no password complexity rules.

---

## 📦 Installation

1. Download the latest release `.zip` file from the [Releases](../../releases) page.
2. Log in to your WordPress admin dashboard.
3. Navigate to **Plugins > Add New > Upload Plugin**.
4. Choose the downloaded `.zip` file, click **Install Now**, and then **Activate**.
5. Open **Settings > Google Security**, add your reCAPTCHA site key (and secret, or GCP project ID + API key for Enterprise), then enable the surfaces you want protected.

Alternatively, install and activate via WP-CLI:
```bash
wp plugin install https://github.com/onedogsolutions/google-security-for-wordpress/archive/refs/heads/main.zip --activate
```

---

## ❓ Frequently Asked Questions

### Are the core hardening features on by default?
No. XML-RPC posture, user-enumeration closure, header hygiene and the file-editor lock all default to off; enabling any of them is an explicit choice under Settings → Google Security (Core Hardening card), via the REST settings route, via the `GSWP_*` constants, or via the `gswp_hardening_*` filters.

### Will blocking or disabling XML-RPC break anything?
Anything that talks to your site over `xmlrpc.php`: Jetpack, the WordPress mobile apps, XML-RPC application-password auth, and incoming pingbacks. If you use none of these, *Disable* is the strongest setting.

### Will blocking user enumeration break anything?
It returns 404 to logged-out visitors for front-end author archives, and 403 on the `/wp-json/wp/v2/users` routes to every user without the `list_users` capability — including logged-in subscribers. Sites that deliberately publish author pages should leave it off; front-end code that must resolve users for subscribers can keep the feature on and whitelist those requests with the `gswp_hardening_allow_user_route` filter.

### Do application passwords bypass two-factor authentication?
For REST API requests, yes by default: this is a deliberate, documented default because blocking app passwords breaks many site-management integrations. Enable "Block application passwords for enforced roles" (Settings → Google Security → Two-factor) to refuse app-password auth for users in enforced roles, optionally exempting specific accounts. XML-RPC password logins for enrolled users are always blocked.

### Does two-factor apply to staging or cloned sites?
Enrolment is bound to the site that issued it: a secret enrolled on production is *foreign* on a clone, so it stops counting there — the user signs in with their password and re-enrols on that host (this closes the window where a code seen on a lower-trust staging box stays valid against production within its time-step). Two situations keep enforcing on staging anyway: enrolments that predate origin stamping are grandfathered, and re-enrolling on staging legitimately re-arms 2FA there by design. For a decisive "no second factor on this box", declare it non-production — set `WP_ENVIRONMENT_TYPE` to `staging`, `development`, or `local` in its `wp-config.php`, or list its hostname under Two-factor → Non-production 2FA bypass. A skipped enforcement is always logged and announced in wp-admin.

### Does the plugin ever fail open?
Only in one deliberate case: when a verification call fails because of *your* reCAPTCHA/GCP configuration (bad key, wrong project, API disabled/quota), the visitor is allowed through so a credential typo never locks out your whole site — and you get an admin notice plus a `diagnose` report saying so. All token problems (invalid, expired, replayed, mismatched action/hostname) fail closed. `gswp_fail_open_on_config_error` turns even the config-error path into a hard failure.

### What happens to my data when I delete the plugin?
Uninstalling deletes the plugin's options, transients, user meta and cron hooks. Set `gswp_uninstall_keep_data` to `1` first to keep everything for a later reinstall.

### Why doesn't the reCAPTCHA script load on every page?
By design: the loader is registered only where a protected form or token field is actually rendered, so ordinary content pages pay no cost. It loads async and is deduplicated to one script tag per site key per page.

---

## 🌐 External Services

* **Google reCAPTCHA / reCAPTCHA Enterprise API** ([google.com/recaptcha](https://www.google.com/recaptcha/) and [recaptchaenterprise.googleapis.com](https://recaptchaenterprise.googleapis.com/)) — the plugin sends form tokens for verification, with the visitor IP address, an action name, and (when Enterprise features are enabled) hashed account identifiers and, for WooCommerce checkouts, order details. Google's script (`api.js` / `enterprise.js`) is loaded on pages with protected forms.
* **Google leaked-credential lookup** (reCAPTCHA Enterprise password check) — sends a small blinded hash prefix with a per-request elliptic-curve encryption; the username and password never leave your server in readable form to Google.
* **Cloudflare / QUIC.cloud published edge IP lists** — fetched only when the corresponding "trusted CDN" option is enabled.

---

## 📝 Changelog

### 2.35.2

* Security: fixed the 2FA OpenSSL fallback — `openssl_encrypt()` and `openssl_decrypt()` had their data and cipher arguments swapped, so hosts without Sodium silently stored TOTP secrets in plaintext. Secrets now encrypt and decrypt through AES-256-GCM correctly; existing plaintext secrets migrate lazily on the next successful verification.
* Security: closed a user-enumeration bypass — the REST users guard matched `/wp/v2/users` case-sensitively while WordPress matches routes case-insensitively, so mixed-case requests got past the block.
* Security: added cross-token 2FA brute-force throttling — 10 failed verification attempts per user or client IP trigger a 15-minute cooldown, and the per-challenge attempt is now counted before verification, narrowing the concurrent-submission race.
* Security: classic reCAPTCHA v3 `siteverify` responses are now checked against the expected action, so a token minted for a lower-risk action cannot be replayed against login or checkout.
* Security: disabling your own two-factor authentication now requires entering a valid current authenticator or backup code, preventing a hijacked session from removing 2FA alone.

### 2.35.1

* Fixed: the Password Defense username lookup-hash salt constant held 65 hex characters, so `hex2bin()` warned on every credential check and returned `false` — the k-anonymity prefix was computed with an empty salt and the site's PHP log filled with warnings. The constant is now the intended 64 characters (32 bytes). The prefix is computed per request and stored nowhere, so no migration or re-check is needed.

### 2.35.0

* Added: non-production 2FA bypass — hosts declared non-production (core `WP_ENVIRONMENT_TYPE` of staging/development/local, or operator-listed hostname patterns) skip the code challenge, the forced-enrolment redirect, and the application-password block; enrolments are kept intact, and a persistent admin notice plus a once-per-request log line run wherever the bypass is live. Patterns matching the current host are dropped unless explicitly confirmed in the same save, so the feature cannot be silently disarmed on production.
* Fixed: the 2FA origin backfill no longer runs on declared non-production boxes — a staging clone that received a version bump first used to stamp itself as every legacy user's origin, permanently disarming the foreign-secret check on that clone (and fail-opening production if such a database was ever pushed onward).
* Added: one warning per user when a stored secret reads as foreign, and a log line when the origin backfill runs; `get_settings` now reports `tfa_site_origin` and `tfa_bypass_active` so the settings screen badges exactly what enforcement sees.

### 2.34.0

* Fixed: Gravity Forms Fraud Defense validation now runs at `gform_validation` priority 9, deterministically before any payment add-on, closing a load-order race that could strand an authorized payment after a rejection.
* Fixed: TOTP secret decryption evaluates Sodium availability before its constants (no fatal on hosts without the extension) and logs one warning per user when a stored secret fails envelope authentication (rotated salts) instead of silently de-enrolling.
* Added: local single-use token cache (hashed, 15-min TTL, `gswp_token_replay_cache_ttl`) as replay defense-in-depth; closes a pre-existing fail-open replay path.
* Added: `/diagnose` now surfaces the masked recent-log tail; same-key reCAPTCHA family conflicts reach the admin notice.
* Added: `gswp_hardening_allow_user_route` filter to exempt legitimate users-route lookups from the enumeration guard; enumeration docs now state exactly which cohorts are refused.
* Changed: log-tail writes batched per request with immediate flush for errors; CDN IP options de-autoloaded.
* Changed: `.distignore` keeps the required `build/` admin bundle in release zips and excludes development artifacts.
* Added: opt-in Core Hardening — XML-RPC posture (off/block/disable), user-enumeration closure (REST users routes + author archives), front-end header hygiene, DISALLOW_FILE_EDIT lock; settings card, REST fields, constants and filters, all default off.
* Added: TOTP secrets encrypted at rest (Sodium secretbox / AES-256-GCM envelope, lazy migration).
* Added: uninstall cleanup of all plugin options, transients, user meta and cron hooks, with `gswp_uninstall_keep_data` opt-out.
* Added: admin notice + diagnose status for configuration-error fail-open, with optional strict mode.
* Changed: reCAPTCHA loader tags load async by default.
* Docs: readme rewritten to describe shipped behavior only; enumeration wording aligned with exact shipped cohorts after adversarial review.

### 2.33.0

* Added: WS Form provider (fifth form integration) held back behind `gswp_provider_ws_form_enabled`, default off.

### 2.21.0–2.32.x

* Staged form-provider takeover system, conflict guard, Account Defender, Transaction Defense, Password Defense, alerts digest, trusted proxies and CDN edge lists. See the project release notes.

---

## 📄 License

Released under the [GPLv2 or later](https://www.gnu.org/licenses/gpl-2.0.html).
