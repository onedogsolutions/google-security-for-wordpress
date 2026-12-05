# AUDIT_REPORT.md — google-security-for-wordpress v2.33.0 (FINAL, post-verification)
**Date:** 2026-12-05 · **Auditor:** Lead Security & Performance Architect (DeepSeek Harness) · **Sandbox:** https://test.onedog.solutions
**Supersedes the interim triage of 2026-12-04 23:5x.** Every item below was reproduced in this checkout (parent greps + independent adversarial verifier pass, 20 claims + follow-ups). Sandbox evidence in `AUDIT_STATE.json → baseline`.

## 0. Executive result
4-track fan-out produced **83 raw findings**. Line-by-line adversarial verification **refuted ≈70 of them**, including *all 6 raw CRITICALs*. The security tracks hallucinated large areas of the codebase: cited `uninstall.php`, `gswp-login.js`, `gswp-woo.js`, `gswp-admin.js`, `gswp-frontend.js`, `gswp-gf-recaptcha.js`, an admin bar, `[gswp_badge]` shortcode, `tfa-enable/disable` endpoints, One Tap/Google Sign-In code, Google Fonts injection, dynamic properties, md5 cookies — **none of these exist** in this tree (`assets/js/` contains only `gswp-2fa-modal.js`, `gswp-blocks-checkout.js`, `gswp-ws-form.js`; REST registers only `/settings`, `/diagnose`, `/refresh-cdn-ips` behind `manage_options`; MainWP child is a single RSA-authenticated `mainwp_child_extra_execution` handler; trusted-device cookies are HMAC'd random tokens with httponly).

**Final honest tally: 0 CRITICAL · 4 HIGH · 4 MEDIUM · 4 LOW.** The most serious real problem is not a classic vulnerability — it is **advertised security that does not exist** (H1) plus the **unproven GF/Stripe ordering invariant** (H2).

## 1. HIGH
| ID | Issue (verified) | Evidence |
|---|---|---|
| **H1** | **readme.txt advertises features with zero implementation.** Claims: “XML-RPC Mitigation: Block or disable xmlrpc.php”, “REST API Protection … prevent author/username enumeration (/wp-json/wp/v2/users)”, “Admin Security Locks: DISALLOW_FILE_EDIT”, “Header Sanitization: remove generator tag, pingback, RSD”, “Google Safe Browsing / Web Risk API” monitoring, “Google Sign-In & One Tap”, unthrottled-login protection. Repo-wide greps: `xmlrpc`/`rest_authentication`/`the_generator`/`remove_action`/`webrisk|safe.browsing`/`accounts.google.com|oauth|id_token`/`login_attempt_is_valid` → **0 matches**. False-advertised protection; users rely on it. | `readme.txt` §4/§3/§2 vs greps (this turn) |
| **H2** | **GF + Stripe “Fraud Defense before PaymentIntent” invariant unproven; PLAN bridge unimplemented.** Provider validates at `gform_validation` prio 20 (`class-gswp-provider-gravity-forms.php:917`); Stripe Add-On (external, on sandbox v7.0.1) reportedly validates ~prio 5/6 creating intents first — must be confirmed against the installed add-on. `PLAN-gf-stripe-repost-replay.md`’s short-lived repost bridge has **no code** (`repost` = 0 matches in PHP/JS), though multi-pass Payment Element handling exists (`:1137`, `:1403`). Sandbox has 0 Stripe feeds → the 10-case matrix has never been run. | provider `:912-918,:1137,:1403`; grep; baseline |
| **H3** | **enterprise.js/api.js loads synchronously** — registered `in_footer=true`, no async/defer anywhere (`wp_script_attributes`/`wp_script_add_data` absent repo-wide); blocking `<script>` confirmed live on wp-login baseline. Duplicate-load protection *does* exist (`script_loader_tag` prio 5 dedup, `recaptcha-loader.php:100`). Site-wide loading itself is intentional and stays. | `recaptcha-loader.php:153-190`; baseline `enterprise_tag_async_or_defer=false` |
| **H4** | **OQ-1: homepage loads NO Fraud Defense loader** while `key_type=enterprise` + keys configured — cross-page telemetry (the stated purpose of site-wide loading) is dead on ordinary pages. Root-cause whether this is an intended per-context toggle or an enqueue regression **before** changing behavior. | baseline `homepage.enterprise_js_count=0` vs `wp_login=1` |

## 2. MEDIUM
| ID | Issue (verified) | Evidence |
|---|---|---|
| **M1** | Application-password logins (REST/XMLRPC) for 2FA-enrolled users **skip the second factor by default** — deliberate design (`enforce_second_factor` early-return; `gswp_2fa_block_app_passwords` default `'0'`), but readme sells “eliminate account takeovers”. XMLRPC password logins *are* blocked (`block_non_interactive:576-583`). Decision: flip default (migration note) + readme caveat, or leave documented. | `two-factor.php:462-477, 572-584, 134` |
| **M2** | **Silent fail-open on misconfiguration.** Classic v3 `invalid/missing-input-secret` → `return true` (`verifier.php:545-555`); Enterprise non-200 (bad key/project, API disabled, quota) → `return true` (`:648-656`). Intentional (“don’t block every customer”) and logged, but an admin has no notice/diagnostic signal that bot protection is off; a quiet 403/429 disables protection indefinitely. Fix: admin notice + `/diagnose` status + optional strict-mode filter. | quotes captured this turn |
| **M3** | TOTP secrets stored **plaintext** in usermeta — active (`gswp_2fa_secret`) and pending (`:1315`); DB compromise ⇒ silent 2FA bypass. Backup codes (password_hash) and trusted-device cookie (HMAC random token, httponly) verified **good**. | `two-factor.php:27-28,1312-1315`; verifier V14 |
| **M4** | **No uninstall handling of any kind** — no `uninstall.php` (source, zip, build), no `register_uninstall_hook`; 80+ options, usermeta, transient, cron `gswp_refresh_cdn_ips` orphaned permanently on deletion. (The raw audit claimed the *opposite* — “uninstall wipes too much” — fabricated.) | find/grep this turn |

## 3. LOW
| ID | Issue | Evidence |
|---|---|---|
| **L1** | No *local* one-use token cache (per-request memo only). Replay is fail-closed server-side via Google DUPE/EXPIRED → `WP_Error` (`verifier.php:676-689`). Add local consumed-token cache as defense-in-depth for the GF-RP-02 matrix case. | V9 |
| **L2** | `append_tail()` full read-modify-write of the log option on every non-info log line (`log.php:109-126`) — autoload=false + 50-entry cap mitigate; throttle or use a dedicated non-autoload store. | V15 |
| **L3** | `.distignore` ships `AUDIT-*.md`, `AUDIT_STATE.json`, `build/`, `dist/`, `*.zip` if zipped from source; readme terminology (Google Cloud Fraud Defense) + badges (no 8.4) + missing changelog pass. | V17; readme |
| **L4** | Autoload trim candidates: `gswp_cdn_ips_quiccloud` 2.3 KB + ~64 other `gswp_*` autoload=on/auto; keep request-path ones, flip the rest after a per-option usage pass. *To verify in-round:* PERF-011/012 micro-items (`GFUtils::get_field_values` memoization, unconditional `gform_get_meta`) — line refs drifted, relocate before touching. | DB baseline |

## 4. Refuted highlights (record, no fix)
MainWP “no signature verification / option wipe” (single RSA-authenticated `extra_execution` entry; updates routed through validated REST callback) · “uninstall drops tables/wipes usermeta” (no uninstall exists) · “Stripe secret keys → JS / cc_last4 / raw form fields” (no such code) · WS Form credential-check lockout & “gswp_verify_action” endpoint (doesn't exist; WS Form validates at full submission) · 2FA “XMLRPC nonce condition bypass”, md5 cookies, md5 backup codes, plaintext-downgraded encryption (actual: HMAC cookie httponly, `password_hash` backup codes) · REST `tfa_*` nonce-less endpoints, admin bar, shortcode, font injection, admin 5 s polling, One Tap sitewide admin, dynamic properties, PHP 8.4-only syntax, txn-defense score-1.0 fail-open (defaults 0.0 fail-closed) · reCAPTCHA “no action/hostname validation, valid=false fail-open” (all validated/fail-closed) · login-page method enumeration (single generic post-auth message) · “WP 6.1 hooks unguarded” (rate-limit code doesn't exist at all).

## 5. Sandbox baseline (details in AUDIT_STATE.json)
WP 7.1.5 / PHP 8.3.37 / MariaDB 11.8.10 · GSW 2.33.0 active, `key_type=enterprise`, site key + GCP key + project configured · GF 3.2.3.1 + Stripe A/O 7.0.1, **0 Stripe feeds**, 1 form · login: 1× enterprise.js **sync**; homepage: **0×** · no passive-load assessments · autoload ≈147 KB site-wide (66/80 gswp options on/auto) · no custom tables, 1 cron hook, debug.log absent · WP_DEBUG off.

## 6. Decisions requested (approval gate)
1. **Approve Phase 3** on branch `audit/security-perf-cleanup` for H2–H4, M1–M4, L1–L4 as scoped.
2. **D2 — H1 disposition (recommend: implement + correct readme).** Implement XML-RPC posture (settings-backed, default safe; preserve Gutenberg/WooCommerce/MainWP routes), close `/wp/v2/users` + `?author=` enumeration, header sanitization, DISALLOW_FILE_EDIT enforcement — behind new settings; simultaneously strip/annotate the Safe Browsing + Google Sign-In/One Tap marketing claims that have no code. Alternative: readme-only correction (no new features).
3. **D3 — GF+Stripe matrix.** Provide Stripe **TEST** keys to create a test-mode feed and run all 10 cases live, or accept D3b: run the 7 Stripe-API-free cases; GF-RP-01/05 = `n/a (no Stripe credentials)`.

## 7. Proposed commit order (ralph rounds)
1. `fix(verifier): loud admin notice + diagnostics on config-error fail-open; optional strict filter [M2]`
2. `perf(assets): async/defer enterprise.js (wp_script_attributes + <6.3 tag filter) preserving site-wide load + dedup; root-cause homepage loader absence [H3, H4]`
3. `fix(2fa): encrypt TOTP secrets at rest (keyed migration) + app-password posture decision [M3, M1]`
4. `chore(lifecycle): uninstall.php with opt-out-aware cleanup (options/usermeta/transients/cron) [M4]`
5. `feat(hardening) [D2]: xmlrpc posture, REST/user-enumeration closure, header sanitization, DISALLOW_FILE_EDIT + readme truth-in-advertising pass [H1]`
6. `fix(gf-stripe): enforce validation order + implement PLAN repost bridge [H2]` — gated on D3; includes first real matrix run
7. `perf(hygiene): local single-use token cache, log-tail throttle, .distignore, autoload trim [L1–L4]`
8. **Final round:** full 10-case GF+Stripe matrix + `php -l` sweep + sandbox regression + AUDIT_STATE finalization → Phase 4 independent diff review.

*No source file and no sandbox state has been modified (read-only baseline only).*
