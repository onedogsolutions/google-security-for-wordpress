# PLAN: Make the 2FA staging bypass actually work

Status: implemented in v2.35.0 (Phase 66, 2026-12-06) and verified live on
test.onedog.solutions the same day (deploy 2.33.0→2.35.0 via Novamira; real
wp-login matrix proved challenge / host-bypass / non-matching re-challenge /
foreign-origin password-only, with notice, log lines and REST surface — see
STATE.md Phase 66). P0 diagnosis on the originally-reported staging box and
the one-time repair of already-poisoned stamps remain operator actions; run
`tests/manual/37-2fa-staging-bypass.php` on staging and production first.
Date: 2026-12-06
Reporter symptom: "We have a bypass built into the plugin to drop 2FA on staging
domains. It's currently not working."

---

## 1. What the "bypass" actually is today

There is **no staging-domain bypass** in the plugin. What exists is the
**origin-binding** feature shipped in v2.10.0 (Phase 25, STATE.md):

- UI label: "Disable 2FA on cloned or moved sites"
  (`src/components/TwoFactorNotice.jsx:361`, option `gswp_2fa_env_binding`,
  default `'1'`).
- On enrolment, `save_profile()` stamps `gswp_2fa_origin` user meta with
  `current_site_origin()` — the host of `home_url()`, lowercased, `www.`
  stripped (`includes/class-gswp-two-factor.php:1696`, `:407-420`).
- `secret_is_foreign()` compares that stamp to the current origin (`:432-443`).
- `user_has_2fa()` returns `false` for a foreign secret (`:373-384`), which is
  the single choke point for the login challenge (`enforce_second_factor()`,
  `:465`), the XML-RPC block (`block_non_interactive()`, `:575`) and the
  profile UI.
- Effect on a correctly-detected clone: the production secret stops working →
  the user signs in **password-only** on staging and is routed into
  re-enrolment (with a fresh grace window, `maybe_reset_grace_for_moved_secret()`,
  `:300-317`).

Verification of the settings path (all intact, not the bug):
`gswp_default_options()` seeds `gswp_2fa_env_binding = '1'`
(`google-security-for-wordpress.php:229,248`); REST reads/writes the same key
(`includes/class-gswp-rest-api.php:178, 1254-1257`); enforcement reads the same
key (`env_binding_enabled()`, `two-factor.php:393-395`).

So the feature is *clone detection*, not *staging-domain detection*. The
operator's mental model ("on a staging domain, 2FA is off") is one the plugin
has never actually implemented. That gap, plus the lineage holes below, is why
it reads as broken.

## 2. Root causes (why it doesn't work on the staging domains)

**RC1 — The clone stamps itself as its own origin (documented poison case).**
`gswp_backfill_2fa_origin()` (`google-security-for-wordpress.php:435-466`)
runs on any site that processes a version-bump upgrade — an existing staging
clone included — and stamps **its own host** onto every enrolment lacking an
origin. Its own docblock admits it: "if the upgrade happens to run on that
clone first, the clone stamps itself as its own origin" (`:430-431`).
STATE.md (Phase 25) explicitly flagged `staging.maddogproducts.com` as needing
a one-time manual fix; there is no record it was ever applied. Once origin ==
staging host, the secret is not foreign, and staging enforces 2FA using the
**same working production code**.

**RC2 — Following the documented remedy re-breaks it, by design.**
The FAQ/recheck path tells the user to re-enrol on the clone. Re-enrolment
stamps `origin = staging host` (`:1696`), so from that moment 2FA is
*legitimately* enforced on staging forever (until the next fresh clone wipes
the usermeta again). A staging box that the team re-enrols on will always look
like "the bypass stopped working."

**RC3 — Legacy enrolments with no stamp are grandfathered.**
`secret_is_foreign()` treats an empty origin as not-foreign (`:437-440`).
A clone whose `gswp_db_version` already equals `GSWP_VERSION` (copied from
production) skips `gswp_maybe_migrate()` entirely (`:411-413`), so staging
never backfills and those users keep passing 2FA with production codes.

**RC4 — `home_url()` identity vs. proxy/alias staging.**
The origin is bound to `home_url()` (deliberately — Host headers are
spoofable). Staging boxes served on a staging domain but whose DB options
(`home`/`siteurl`) or copied `WP_HOME` constants still name the production
host — or that set the `gswp_2fa_site_origin` filter to the production host —
compute an origin equal to the stamped one → not foreign → 2FA enforced.

**RC5 — Even when detection works, "2FA is off on staging" only half-happens.**
`maybe_enforce_setup()` (`:224-263`) and `restrict_app_passwords()` (`:185-192`)
key off `role_is_enforced()`, not `user_has_2fa()`. On a detected clone, admin
users are still herded to `profile.php` with a countdown notice and
application-passwords are still blocked for enforced roles — the box does not
behave like "2FA dropped," which feeds the "not working" report.

**RC6 — Zero observability.**
No log line when a secret goes foreign, when the backfill runs, or when the
enforcement is skipped for any reason. `wp_get_environment_type()` /
`WP_ENVIRONMENT_TYPE` is referenced nowhere in the plugin. There is no screen
or command showing the computed origin or the stored stamps, so field
diagnosis is impossible. (All three connected Novamira endpoints returned
expired-OAuth 401s during this investigation, so live state was not read.)

**Reverse hazard (must be regression-tested).** If a version bump first runs
on staging (normal deploy order) and that DB is ever *pushed* to production,
production enrolments carry staging-host stamps → `user_has_2fa()` false on
production → **silent password-only logins on the live site**, with no log
(only the envelope-auth path logs, and only when salts differ).

## 3. Fix design

### P0 — Diagnose the live box before changing it (no code)

On each affected staging site (WP-CLI):

```bash
wp option get gswp_2fa_enabled gswp_2fa_env_binding gswp_db_version home siteurl
wp eval 'echo function_exists("wp_get_environment_type") ? wp_get_environment_type() : "n/a";'
wp db query "SELECT user_id, meta_value FROM wp_usermeta WHERE meta_key IN
  ('gswp_2fa_origin','gswp_2fa_enabled') ORDER BY meta_key, user_id;"
```

Decision tree:
- any `gswp_2fa_origin` == staging host → **RC1/RC2**
- enrolments with no `gswp_2fa_origin` row → **RC3**
- `home` option (or `WP_HOME` constant) == production host → **RC4**

Also: re-auth the Novamira MCP connections, and add the maddog endpoints, so
this class of report is inspectable next time.

### P1 — Add a real, deterministic non-production bypass (the missing feature)

In `GSWP_Two_Factor`:

1. New static `second_factor_bypassed()` returning true when **any**:
   - option `gswp_2fa_bypass_hosts` (new, default `''`) contains a
     comma-separated pattern that `fnmatch()`es `current_site_origin()`
     (patterns lowercased/scheme-stripped at save time; supports `*` — e.g.
     `*.staging.example.com,staging.*`), **or**
   - `wp_get_environment_type()` is a non-production value
     (`development`/`staging`/`local`) **and** the new option
     `gswp_2fa_bypass_nonprod_env` is `'1'`.
   The bypass is inert unless the operator opted in per site, and it can never
   fire on production unless someone deliberately lists the production host
   (see guard below). Storing both options in production's DB means every
   fresh clone self-disables by hostname — no per-clone action ever again.
2. Gate it — early return, before any challenge/lockout behavior — in exactly
   the four enforcement paths:
   - `enforce_second_factor()` (login challenge),
   - `block_non_interactive()` (XML-RPC),
   - `maybe_enforce_setup()` (profile redirect + grace notice),
   - `restrict_app_passwords()` (app-password block; on a host where the
     second factor is intentionally off, blocking app passwords protects
     nothing).
   Profile enrolment UI stays fully functional (a team that *wants* 2FA on a
   staging box can still enrol).
3. Make it loud, per request (once, via a static flag, like `log_no_crypto_once`):
   - `GSWP_Log::warning( '2FA: second factor bypassed on host <origin>
     (matched <pattern> / environment <type>)' )`
   - an admin notice on the bypassed host: "Two-factor enforcement is
     bypassed on this host (non-production policy)." Nobody should ever have
     to guess whether the bypass fired — that silence is half of this bug.
4. Guard at save time (REST): if the host list matches
   `current_site_origin()` on save, accept but require a
   `gswp_2fa_bypass_confirm_own_host=1` flag from the UI and log a warning;
   refuse patterns that match nothing sane (`.*`, empty).
5. Wire options: `gswp_default_options()` (`2fa_bypass_hosts`,
   `2fa_bypass_nonprod_env`), REST `get_settings` (also expose computed
   `tfa_bypass_active` so the UI can badge it — MainWP bridge inherits for
   free), `update_settings` (sanitize), `App.jsx` defaults.

### P2 — Hardening of the origin lineage (stop re-creating RC1/RC3)

1. `gswp_backfill_2fa_origin()`: skip when
   `wp_get_environment_type()` is non-production (a declared staging box must
   never claim to be the origin of production secrets), and log what it did
   (`"backfilled N enrolments with origin=<host>"`). This is strictly
   available on WP ≥ 5.5; below that, unchanged.
2. Log once when `secret_is_foreign()` first flips a login (same once-per-user
   pattern as the envelope-auth warning in `get_user_secret()`).
3. One-time repair for already-poisoned boxes (replaces the ad-hoc STATE.md
   note): set the affected users' stamp to the true origin, or delete it so
   the fail-open re-enrolment path engages:
   ```sql
   UPDATE wp_usermeta SET meta_value='example.com' WHERE meta_key='gswp_2fa_origin';
   -- or, to force clean re-enrolment on the clone:
   DELETE FROM wp_usermeta WHERE meta_key IN
     ('gswp_2fa_origin','gswp_2fa_grace_start','gswp_2fa_grace_reset_origin');
   ```
   Note deleting `gswp_2fa_origin` alone grandfathers the secret as valid
   (RC3) — on staging that is harmless *once P1 lands* (bypass matches the
   host regardless of stamps), which is exactly why P1 is the durable fix and
   the meta surgery is only band-aids.

### P3 — Admin UI (`src/components/TwoFactorNotice.jsx` + rebuild)

New rows after the env-binding toggle:
- "Bypass 2FA on non-production environments" toggle (`tfa_bypass_nonprod_env`)
  with the `WP_ENVIRONMENT_TYPE` requirement spelled out in help text.
- "Staging/non-production host patterns" text input (`tfa_bypass_hosts`).
- A live badge from `tfa_bypass_active`: "Bypass ACTIVE on this host" vs
  "current host: X (enforced)". `npm run build` per repo convention.

### P4 — Verification

`tests/manual/37-2fa-staging-bypass.php` (same style as the existing manual
suite): prints env type, master/env-binding options, `home`/`siteurl`,
computed `current_site_origin()`, bypass option values + `second_factor_bypassed()`
verdict, and every enrolled user's origin vs. current, then prints which RC
(branch of the decision tree) applies to this box.

Regression matrix (staging + production, same fresh clone):

| # | Scenario | Expected |
|---|----------|----------|
| 1 | Production host, nothing configured | challenge enforced (unchanged) |
| 2 | Staging clone, host matches list | password-only login; no profile redirect; app passwords allowed; log + notice present |
| 3 | Staging clone, `WP_ENVIRONMENT_TYPE=staging`, env-bypass on | same as 2 |
| 4 | Bypass on, user with valid local enrolment | logs in without challenge (documented), enrolment preserved |
| 5 | Trusted-device + Account Defender step-up | unchanged on production |
| 6 | Backfill version bump running on non-prod box | no stamps written; log line emitted |
| 7 | Poisoned staging DB pushed to production (stamp = staging host) | production challenge still enforced (origin check still fails open today — log the foreign flip; the notice/logging makes it visible; decide: keep fail-open per Phase 25 rationale, or gate fail-open behind `environment type == production` assertion) |
| 8 | Production host accidentally listed | warning logged; confirm flag required; UI badge ACTIVE |

### Release (repo convention)

Version bump 2.35.0 (header, `GSWP_VERSION`, readme stable tag + changelog +
corrected FAQ, `package.json`/lock), STATE.md phase entry, `npm run build`,
release zip per `.distignore`.

## 4. Open decisions for the operator

1. Default posture for `gswp_2fa_bypass_nonprod_env` on new installs:
   **recommended ON** (it only fires when an operator explicitly set
   `WP_ENVIRONMENT_TYPE` to a non-production value) — confirm; the host-list
   default is empty either way.
2. Canonical staging naming: is there a fleet-wide pattern
   (`staging.*`, `*.staging.*`, `*.onedog.solutions`) that should ship as the
   recommended list in the FAQ?
3. Symptom confirmation: the analysis above ranks RC1/RC2 highest (staging box
   carries stamps equal to its own host — legacy backfill poison and/or
   re-enrolment on staging). P0 is one read-only WP-CLI pass; if you can run
   it (or re-auth Novamira), the fix lands on the confirmed branch instead of
   the whole tree.
4. Whether `restrict_app_passwords()` honoring the bypass on staging matches
   your workflow (recommended yes — blocking app-passwords while the second
   factor is intentionally off protects nothing and breaks staging tooling).
