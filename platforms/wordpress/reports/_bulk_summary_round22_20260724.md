# Round 22 — 5k–50k random sample diagnosis (gated protocol)

- **Date:** 2026-07-24
- **Pool:** 1,431 in-band (5,000 ≤ installs ≤ 50,000), unscanned → `random.sample(30)`
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — 68 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**
- First round run under the new protocol rules **E-1 / E-2 / F-1 / F-2** (added after round 21's mistakes).

## Outcome (first)

- **1 NEW CONFIRMED finding — `wpematico` (WPeMatico RSS Feed Fetcher) v2.8.22, ~10,000 installs.**
  **Contributor+ Missing Authorization → SSRF with public republishing of internal-network content.**
  CVSS ~8.5. PoC: `poc/wp_wpematico_2.8.22_contributor-ssrf-arbitrary-campaign-run/`.
  This is the highest-impact finding of the last several rounds, and the **first confirmed SSRF**.
- **67 candidates → manual false positive**, each with a written reason in the KB.
- Venue: **WPScan** (`SSRF` / Min Access `Contributor`). Patchstack rejects Contributor-and-higher outright,
  so despite the impact it is out of their paid scope — mVDP only.

## The finding

A four-link chain, each link individually mundane:

1. **`wpematico_class.php:187-205`** — the campaign CPT is registered with `capability_type => 'post'` and
   `map_meta_cap => true`. Editing a campaign is therefore a **Contributor-level** capability.
2. **`app/campaign_edit.php:150`** — the campaign editor mints *both* required tokens (`edit-campaign` and
   `wpematico-run-now-nonce`). The enqueue callback *does* check `$post->post_type == 'wpematico'`, so the
   nonce is not leaking site-wide — the problem is that the gate in front of it is Contributor-level while the
   actions behind it are administrative.
3. **`save_campaigndata()`** (on `save_post`) — verifies the nonce, **no `current_user_can`** → the Contributor
   stores an arbitrary `campaign_feeds[0]` URL.
4. **`RunNowX()`** (`wp_ajax_wpematico_run`, `app/campaign_edit.php:186`) — verifies the nonce, **no capability
   check and no ownership/`post_status` check** on `absint($_POST['campaign_ID'])` → the server fetches it.
   `app/campaign_fetch.php::__construct()` validates nothing either.

**Dynamically confirmed, end to end.** Contributor `rtcontrib22`:
- opened `post-new.php?post_type=wpematico` → HTTP 200, both nonces present;
- stored `campaign_feeds[0] = http://internal-secret/feed.xml` — a Docker host with **no published port**, so a
  browser cannot reach it at all;
- ran `wpematico_run` → run log: `Processing feed http://internal-secret/feed.xml`, `Processed Posts: 1`;
- post 76 was created with **`post_status=publish`** containing `INTERNAL_API_KEY = RT-SSRF-PROOF-…`;
- an **anonymous, cookie-less** `GET /?p=76` returned **HTTP 200 with the secret**.

Two impacts beyond the SSRF itself:
- **Unauthorized publishing.** Campaigns default to `campaign_posttype = 'publish'`, so a Contributor — a role
  that cannot publish — causes content to go live.
- **Cross-user campaign execution.** `campaign_ID` is unvalidated, so a Contributor can force-run *any* other
  user's campaign, including an administrator's.

### Follow-up run: the two claims I had only inferred from code are now measured

The first write-up asserted these from source. They were re-tested directly, because "reads like it follows
from the code" is exactly the failure mode that produced round 21's corrections.

- **Cross-user execution — CONFIRMED.** Campaign 77 was created with `post_author=1` (administrator) pointing at
  `http://internal-secret/feed2.xml`. Contributor `rtcontrib22` took the run-now nonce from **their own** new
  campaign screen and POSTed `campaign_ID=77` → HTTP 200, `Processing feed http://internal-secret/feed2.xml`,
  `Processed Posts: 1`; post 79 created `post_status=publish`; anonymous `GET /?p=79` → HTTP 200 with
  `ADMIN_CAMPAIGN_SECRET=RT-XUSER-PROOF-4b91`. The mechanism is that the nonce is **action-scoped**
  (`wpematico-run-now-nonce`), not per-campaign.
- **Role floor — CONFIRMED.** Subscriber `rtsub22` gets **HTTP 403** on `post-new.php?post_type=wpematico`,
  obtains neither nonce, and a direct `admin-ajax.php` call is refused. So "minimum privilege = Contributor" in
  the submit pack is measured, not a guess — which also means the finding genuinely cannot be pushed into
  Patchstack's Subscriber-or-below paid scope.

**Honest caveat, stated in the report:** read-back requires the target to return **RSS/XML-parseable** content —
that is what turns the response into a post. Against anything else the request still leaves the server but
nothing is echoed, i.e. it degrades to **blind** SSRF (which Patchstack excludes anyway).
**Minimum privilege is genuinely Contributor** — measured, see the follow-up run above. Not relabelled to fit scope.

## The new rules earned their place this round

- **E-1 (reachable in the vendor's supported configuration?)** closed `spinupwp` fast: the flagged `file_get_contents`
  LFI reads `getenv('HOME').'/.spinupwp-login.secret'` — not request input — and the entire `MagicLogin` class is
  only instantiated when `getenv('SPINUPWP_SITE')` is set, i.e. only on SpinupWP-managed hosting.
- **F-1 (audit every use of a shared gate)** is what produced the finding. The recon flagged
  `wpematico_functions.php:1807` as an SSRF *sink*; enumerating all 20 AJAX registrations and checking each
  enclosing function is what surfaced `RunNowX` as the unguarded *entry point*. Reading only the flagged line
  would have found nothing.
- **E-2 (judge by state, not response)** mattered: the AJAX response never contains the internal secret. The
  proof is in the run log and the created post.
- **F-2 (submission unit = defect)**: `campaign_edit.php:194` (unescaped `echo` of the run log) is in the same
  handler, but the log is returned *to the caller*, i.e. self-XSS. Documented inside the one report rather than
  filed as a second finding.

**A correction to my own tooling note:** the ad-hoc AJAX audit script I used greps for
`check_ajax_referer|wp_verify_nonce` and therefore reported `wpematico_feed_viewer` as having *no* nonce. It
uses **`check_admin_referer`**. That handler is a full-response SSRF primitive but is admin-only (nonce minted
on the `manage_options` Tools page, plus a referer check). Recorded in the KB so the next audit includes
`check_admin_referer`.

## Tiering (all 30 assigned)

- **T1 (full read, 5):** `wpematico` (surface 29.0), `wp-google-my-business-auto-publish` (8.5), `customify` (6.0),
  `send-pdf-for-contact-form-7` (6.0), `media-file-renamer` (4.5)
- **T2 (flow-slice, 4):** `embed-form`, `wp-native-php-sessions`, `spinupwp`, `favorites`
- **T3 (recon + spot-check, 21):** all auto-suppressed; no authz/dataflow solo hits survived.

## Why the 67 were FP (representative)

- **Admin-screen output (wpematico ×46):** `app/settings_page.php` is rendered by
  `add_submenu_page(..., 'manage_options', ...)` — an administrator echoing options they control.
- **Nonce minted only on a `manage_options` page (wp-google-my-business ×3):** all three capability-free handlers
  (`save_authentication_details`, `delete_gmb_settings`, `delete_post_on_google`) take nonces printed inside the
  admin options page. Audited all 11 AJAX registrations; the other 8 check `edit_post`/`manage_options`.
- **Administrator-only REST (media-file-renamer ×2):** `permission_callback => can_access_features` is
  `current_user_can('administrator')`.
- **Developer-registered callback DI (customify ×3):** `call_user_func(pixcustomify::callback($rule, …))` — the
  callable comes from the plugin's own field definitions.
- **Not actually a sink (send-pdf ×4):** PHP's `header()` has rejected CR/LF since 5.1.2, so `$_GET['idform']`
  cannot split `Content-Disposition`; `die('No reference!')` is a literal.
- **Self-scoped (favorites ×2):** `CookieConsent` acts on the calling visitor's own consent record.
- **Admin-notice dismissal only (wp-native-php-sessions, embed-form):** impact nil.

## Lab hygiene

Test campaigns and ingested posts deleted, `rtcontrib22` removed, `internal-secret/feed.xml` canary removed,
`wpematico` deactivated and its directory deleted, stale round-20 test post 68 removed. `active_plugins` matches
the baseline; front-end HTTP 200. **Left in place deliberately:** `rt_solace_authz_verify_helper.php` — that is
the live helper for the round-21 merged solace PoC, not residue.

## Cumulative

KB after round 22: **5,697 findings · 338 confirmed · 4,429 false positives.** ~510 plugins across rounds 6–22.
