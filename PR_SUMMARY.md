# Google Security for WordPress — security/perf audit & remediation (`audit/security-perf-cleanup`)

**20 files, +3141/−96** on top of `main` (759fdf7 → 6109ad0). Process: 8-round fix/verify loop on sandbox `test.onedog.solutions` + Phase-4 adversarial review of the full diff (6 findings, all remediated — below). `php -l` 74/74, clean redeploy from HEAD with md5 parity, site healthy throughout.

## What changed, by theme

- **2FA secrets encrypted at rest (M3).** TOTP secrets move to a versioned `enc:v1:` envelope — sodium secretbox primary, AES-256-GCM fallback behind a *live canary* (the sandbox FPM build rejects every `openssl_*` cipher despite listing them; the canary caught it), plaintext only if no AEAD engine exists. Lazy migration on verified successes; malformed/tampered/foreign-salt envelopes fail closed. Sodium availability is checked *before* its constants (P4-1); a failed envelope now logs one warning per user so silent de-enrolment after salt rotation is visible (P4-3). Backup codes remain separately `password_hash`-ed.
- **Config-error fail-open made loud (M2).** Credential/config failures still admit visitors (deliberate) but stamp a 15-min transient → site-wide admin notice (nonce+capability dismiss) + a `/diagnose` REST block, scrubbed of key material. `gswp_fail_open_on_config_error` flips to strict.
- **Async Fraud Defense delivery (H3).** `enterprise.js`/`api.js` load `async` by default (filter `gswp_loader_script_strategy`: `async|defer|''`), site-wide loading scope untouched per operating constraint; every consumer audited late-API-safe (bounded 100 ms poll bootstraps); login-page raw `<script>` path aligned. Same-key dual-family conflicts now reach the admin notice, not just logs (F).
- **Gravity Forms ordering determinism (H2).** `gform_validation` moved 20 → **9**, so our verdict *always* precedes `GFPaymentAddOn::maybe_validate` @20 (proven live against the add-on's own registration) — closes the "rejection after authorization" stranding window that previously held only by plugin-name alphabetical luck. Zero-charge audit defect A (`order_total` → real lead via `create_lead`) verified fixed in 2.31.0; diagnostics gained the masked log tail (E) + family-conflict notice (F).
- **Opt-in core hardening, all default OFF (H1).** XML-RPC posture (`''|block|disabled`), user-enumeration closure (users routes 403 for everyone lacking `list_users` — incl. logged-in subscribers, docs now exact, with `gswp_hardening_allow_user_route` exemption filter — plus author-archive 404 for logged-out), header hygiene, `DISALLOW_FILE_EDIT` lock (never overrides a pre-existing constant). Constants > options > filters; settings card + REST fields; admin-post save with nonce + `manage_options` + whitelist.
- **Uninstall cleanup (M4).** Scoped `gswp_*` options/transients/usermeta/cron sweep, multisite-aware (semantics documented, P4-6), per-blog keep-data opt-out, dry-run mode; `LIKE` escaping proven on live MySQL.
- **Hygiene (L1–L4).** Local one-use token cache (hashed, 15-min TTL, `gswp_token_replay_cache_ttl`, never stamped on fail-open) — also closes a pre-existing Enterprise fail-open *replay* path (P4-5); log tail batches per request with error-tier immediate flush; `.distignore` ships **including `build/`** (P4-2 — the admin app enqueues `build/index.js`) and excludes audit artifacts; CDN option family de-autoloaded (−2.7 KB, verified live).

## Evidence

- **GF/Stripe regression matrix: 8 pass / 2 documented `n/a`** (GF-ZC-01…03, GF-RP-02/03/04/06/07 pass on the final re-run with real Google assessments on first-sight tokens and zero Google egress on replays; **GF-RP-01/05 `n/a`** — sandbox has no authenticatable Stripe TEST keys and PaymentElement/3DS/decline-retry needs a real browser; nothing fabricated).
- Clean redeploy from git HEAD (rename → fresh extract → health → delete backup); 74/74 `php -l`; readme claims individually greppable against code; no secrets in any log/commit/output (masked throughout).
- Phase-4 adversarial review verdict after remediation: **release-ready** (P4-1…P4-6 all fixed + live-verified; P4-2 was a real release blocker — next zip now carries the rebuilt admin bundle with the corrected application-password notice copy).

## New configuration surface

Options (all default off/empty): `gswp_xmlrpc_mode`, `gswp_block_user_enumeration`, `gswp_header_hygiene`, `gswp_lock_file_editor`, `gswp_uninstall_keep_data`.
Filters: `gswp_loader_script_strategy` (`'async'`), `gswp_fail_open_on_config_error` (`true`), `gswp_token_replay_cache_ttl` (900; `<=0` disables), `gswp_hardening_allow_user_route` (`false`).

## Deferred (documented, none blocking)

- **D** — multi-page GF forms verify tokens on every page (product decision; enforcement-wide posture kept).
- **PERF-011/012** — audit line refs drifted; relocated targets don't exist / are already guarded — recorded in `AUDIT_STATE.json`.
- **GF-RP-01/05** — re-run with real Stripe TEST keys + browser when available.

## Rollout advice

1. Deploy; watch the new config-error admin notice and `POST /wp-json/gswp/v1/diagnose` for the first 24 h.
2. Enable hardening switches one at a time (XML-RPC `block` before `disabled`; enumeration closure last — audit subscriber front-end lookups first or use the exemption filter).
3. If `auth` salts must rotate, expect (and now see logged) 2FA re-enrolment prompts.
4. Build/release: keep `build/` in the zip (regenerated via `npm run build`); `.distignore` keeps audit/dev artifacts out.
