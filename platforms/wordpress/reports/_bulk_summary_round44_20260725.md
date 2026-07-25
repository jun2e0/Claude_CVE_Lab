# Round 44 — whole-directory (--all) + engine2 re-enabled

- **Date:** 2026-07-25
- **Pool:** **first round on the new intake** — `pick_targets.py --all --browse updated --random --min 1000 --max 50000`
  (whole plugin directory, recently-updated, uniformly-random within the band — NOT the fixed high-risk categories) → 30 slugs
  (mxchat-basic, storegrowth-sales-booster, corvuspay/barion/mollie payment, easy-demo-importer, poll-maker, yop-poll,
  freesoul-deactivate-plugins, visualizer, wc-blacklist-manager, call-tracking-metrics, …)
- **Recon:** engine0/1b/4 **+ engine2 (semgrep, Docker image) re-enabled** — 140 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**; 138 manual FP + 1 retained annotated weakness

## Outcome (first)

- **0 new packageable findings**, but the new intake proved its worth: **mxchat-basic** (an AI chat plugin that the fixed
  category list would never have surfaced) came in as the #1 target with a **12-endpoint unauthenticated surface**.
- Its most interesting issue — a **broken session-ownership authorization** — is a genuine code defect but is
  **bearer-token-gated** (128-bit CSPRNG `session_id`), so it is not cleanly exploitable. Kept as an annotated candidate.
- **138 candidates → manual false positive**, each with a written per-plugin reason in the KB.

## mxchat-basic — real-but-token-gated broken authorization (kept, low)

`includes/class-mxchat-integrator.php`
- `mxchat_fetch_conversation_history` (`:441`, `wp_ajax_nopriv_`) carries a `// SECURITY FIX: Verify session ownership`
  comment, but on an owner **mismatch** it does **not deny** — it **overwrites** `mxchat_session_owner_{id}` with the
  caller's identifier (`:459`) and returns `get_option("mxchat_history_{id}")` **anyway** (`:462/:474`).
- `mxchat_fetch_new_messages` (`wp_ajax_nopriv_`) has **no ownership check at all** — direct
  `get_option("mxchat_history_{session_id}")`.
- So both return an **arbitrary session's chat history by `session_id`**. **BUT** `session_id` is a **128-bit CSPRNG**
  (`window.crypto.getRandomValues`, `chat-script.js generateSessionId`) — an unguessable bearer token — and
  `mxchat_refresh_nonce` hands the chat nonce to anyone. This is the vendor's explicit *"session_id IS the credential"*
  model: no enumeration; a real exploit needs the victim's token (leak / XSS). PDF/Word upload is
  `wp_check_filetype` `.pdf`/`.docx`-only + a forced random `.pdf` save name (not arbitrary upload). A possible
  token-independent vector — stored XSS via an unauth chat message rendered in the admin conversation viewer — is
  **unverified** (the admin JS was observed using `textContent`). KB `dbdd0b9bccac9372` (severity low).

## The other strong leads, and why they're clean

- **`storegrowth-sales-booster`** — the 12 `save_settings` handlers are `check_ajax_referer('spsg_ajax_nonce')` with no
  capability check, **but** `spsg_ajax_nonce` is `wp_localize_script`'d only inside `admin_enqueue_scripts` when
  `$hook === modules/settings_page_hook` (`Assets.php:85/108`) → minted only on the plugin's own admin pages, so a
  Subscriber can't obtain it (class-7 FP). `fly_cart_frontend`'s `call_user_func([$this,$method])` is bounded by
  `sanitize_key` + `method_exists` to this class's cart methods.
- **`corvuspay`** — `openssl_pkcs12_read(file_get_contents($_FILES[cert]))` is the admin WooCommerce-gateway certificate
  upload (`manage_woocommerce`).
- **`easy-demo-importer`** — one-click demo importer (`manage_options` + nonce).
- **`doneren-met-mollie` / `pay-via-barion`** — payment return/webhook verifies with the gateway API server-side.
- **poll-maker / yop-poll** — by-design public voting + admin builder.

## Note (patterns)

Reinforces: **`session_id` = CSPRNG bearer token** makes a "fetch-by-session-id" IDOR non-enumerable (like a capability
URL) — a broken ownership check is a code smell but not a clean unauth vuln unless the token leaks or the render path
gives token-independent impact (stored XSS to admin). Also: a `save_settings` handler gated by a nonce that is minted
**only on the plugin's `$hook`-gated admin pages** is admin-only (class-7 FP), and a bounded `call_user_func([$this,
sanitize_key($method)])` + `method_exists` dispatch is not arbitrary invocation. Engine2/semgrep ran this round and its
cross-signals were folded into triage.

## Lab hygiene

No plugin installed to the live target this round (static review only; the mxchat authz weakness was assessed statically —
its exploitability hinges on token secrecy, not a reproducible unauth request). Baseline unchanged.

## Cumulative

KB after round 44: **5,846 findings · 343 confirmed · 8,829 false positives.** First round of the whole-directory random
intake **with engine2 on** — it surfaced a plugin (mxchat) the category list would have missed, validating the broader
intake; the finding there is a real-but-token-gated authz weakness, not packageable. The session's confirmed win remains
**blocks-for-shopengine 2.4.3 Contributor stored XSS** (R38).
