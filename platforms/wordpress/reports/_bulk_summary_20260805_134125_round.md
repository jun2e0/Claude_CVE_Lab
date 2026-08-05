# Round summary — 2026-08-05 (band 5,000–50,000, seed 731020) — first round with engine 8

Selection: `# 20/876 targets (installs 5000-50000, intake=all/browse=popular/band-scan, order=random)`.
No top-up: 876 unscanned plugins remained in the band, so the pool is nowhere near drained.
`--band-scan` finished the enumeration in **17 API calls** by stopping after three consecutive
pages entirely below the floor.

## Coverage

```
Targets 20 / Candidates 41 / Confirmed 1 / Manual-FP 40 / UNREAD 0
진입점 스윕(§H-7c): 완주 20/20, 진입점 120, NO-GUARD 11, nopriv+논스만 3, 미가드∩민감객체 1
engine7 축(§H): authbypass 1/1, nonce 1/1, poi 18/18
```

`GATE: PASS (UNREAD=0, CVE-DD=0, CHAIN=0, SWEEP=20/20)`

T1 7 / T2 0 / entry-point-sweep-only 13. NOT COVERED 0.
engine 2 (semgrep) was on. Axes with **zero starred rows this round**: sqli, xss, upload, rce, ssrf —
the axes ran, they starred nothing; that is not the same as "not looked at".

**engine 8's first round is the story.** It enumerated 120 entry points across the 20 targets and
found the round's only confirmed finding on a plugin that produced **zero candidates from every
other engine** — a target that, under the previous gate, would have closed as `OK` on the
technicality that a plugin with no candidates has no unread ones. That is exactly the hole engine 8
was built to close, and it closed it on the first attempt.

---

## Confirmed — `uicore-elements` 1.3.16: unauthenticated arbitrary `WP_Query`

**40,000 active installs.** `GET /wp-json/uielem/v1/load_more/` is registered with
`permission_callback => '__return_true'` (`includes/class-rest-api.php:22`). Its handler decodes a
request parameter into an **array** and the widget hands that array to `WP_Query` wholesale:

```php
// class-rest-api.php:93 — apg_load_more()
$current_query = json_decode( urldecode( $request->get_param('current_query') ), true );
$data = $widget->render_ajax( $current_query );

// utils/post-component.php:1108 — TRAIT_query_posts(), the 'current' branch
$query_args = $default_query;          // <- the caller's array, wholesale
...
$this->_query = new \WP_Query( $query_args );
```

Only `paged`, `tax_query` and `posts_per_page` are overwritten afterwards. `post_status`,
`post_type`, `author`, `s` and every other argument stay under the caller's control, and `WP_Query`
applies an ownership restriction only when a `perm` argument is present — which it is not.

**Confirmed dynamically**, unauthenticated and cookie-less, against a real Elementor page carrying
the Advanced Post Grid widget in `current` mode. The transient the route keys on was created by an
**anonymous page view**, not seeded by hand:

| request | result |
|---|---|
| baseline (no `current_query`) | published posts only |
| `{"post_status":"private"}` | `Private: RT SECRET PRIVATE POST` + canary `RT-CANARY-PRIVATE-9f3a2b` |
| `{"post_status":"draft"}` | draft canary returned |
| `{"post_status":["pending","future","trash","draft"]}` | 12 KB of unpublished content |
| `{"post_type":"any","post_status":"any"}` | private + draft + pages + pending together |

The response contains **title, full content, author and date** — not just titles.

**Escalation (§I): the breadth is the escalation.** `post_type` is equally attacker-controlled.
Registered a `public => false` custom post type — the shape plugins use for form entries, orders and
membership records — and read it unauthenticated: canary `RT-CANARY-CPT-4d9e` came back together
with the simulated PII in its body. What does **not** work: targeting a single post with `p`
returned an empty body; the widget renders only title/content/author/date/terms, so `meta_query` can
filter on post meta but never prints it; and `WP_Query` is read-only, so there is no write primitive
and no privilege gain. The honest impact statement is therefore "any post-type content", not
"unpublished blog posts", and it stops there.

### CVE due diligence — `new`, at source depth

Four CVEs exist for this plugin. Three are CWE-79 stored XSS (CVE-2025-58196, CVE-2026-39708,
CVE-2025-1054) — a different class. The one same-family candidate is **CVE-2025-6253** (CWE-862,
CVSS 7.5, ≤ 1.3.0), and it names its function: *"Arbitrary File Read … via the `prepare_template()`
function due to a missing capability check"*.

Downloaded 1.3.0 and read it: **all four** REST routes were `__return_true` there, and the 2025 fix
added `check_for_permission` (`current_user_can('manage_options')`) to exactly two of them —
`prepare_template` and `check_connection`. `load_more` and `submit_actions` are still `__return_true`
in 1.3.16, but that is by design: `load_more` is front-end pagination. `apg_load_more` already had
the same `json_decode(current_query)` shape in 1.3.0, so this is neither a regression of that fix
nor an incomplete version of it — it is a **different root cause in a different function**.

### Venue — WPScan (computed, not recalled)

`python scripts/venue.py --slug uicore-elements --type private-post-access --privilege unauthenticated --cvss 7.5`

- **Wordfence — OUT.** `Private/Hidden/Draft/Pending/Password Protected Post Access` is on the
  explicit out-of-scope list. (The 40,000 installs clear the ≥50,000 "All Remaining" tier only for
  the Resourceful/1337 tiers, so the threshold is moot behind the type exclusion.)
- **Patchstack — OUT.** Content disclosure is not on the accepted-type list, and *"Sensitive data
  exposure … and similar low-impact information disclosures"* is in their REJECT section.
- **WPScan — IN.**

⚠ **A judgement call worth stating rather than burying:** the CPT result means that on a site
storing customer records in a non-public post type, the same request returns PII, which would map to
Wordfence's in-scope `Unauthorized Data Access (PII / User Data)` rather than to the excluded
private-post-access type. That depends on the victim site's other plugins, so it is **not claimed
here** — the environment-independent impact is what is reported.

---

## Two tool defects this round exposed

**1. authbypass axis called every registration form an authentication bypass.**
`sensei-lms` (9,000 installs) tripped it: `sensei_process_registration` is nonce-gated, and the id
passed to `wp_set_auth_cookie()` is the return value of `wp_create_user()` two lines above — the
attacker is logged in as the account they just created for themselves, which is what registration
means. The axis flagged it because the *arguments* to `wp_create_user` are request-derived. Fixed
with `minted_identity()`, which breaks the chain when the id came from a creation call; both the
CRITICAL branch and the HIGH "login after lookup" fallback needed it, because fixing only the first
demoted the row instead of removing it. The shape is now a negative control in `test_axes.py`
(42/42).

**2. `bulk_scan.py` spells the slug-file flag `--file` while `coverage_reconcile.py` — run on the
same file at the end of the same round — spells it `--slugs-file`.** That cost two aborted starts in
one session; `--slugs-file` is now an alias. Related: the scan's log stayed 0 bytes for minutes
because stdout is block-buffered when redirected, which is indistinguishable from a hung process. I
resolved it by checking memory growth and downloaded artifacts rather than the log, but the right
fix is line-buffering, and that is still outstanding.

## Other targets

- **`sensei-lms`** — 73 entry points, 4 unguarded, none reaching a sensitive object; 8 poi rows are
  admin-screen settings writers. Worth recording for any future finding here: Sensei is an
  **Automattic** product, and Wordfence's Out-Of-Scope **Asset** List excludes all Automattic
  products outright, independently of type or install count.
- **`uicore-elements`'s other sweep row** — `process_submission` reaching a "credential option" is a
  false positive of the sensitive-object heuristic, and the §H-7a shape exactly:
  `validate_recaptcha()` reads the reCAPTCHA secret only to POST it to Google's siteverify endpoint
  and compare the boolean. The secret never reaches the response.
- **`woocommerce-for-japan`** (7 poi), **`tlp-portfolio`** (2 poi), **`materialis-companion`** (1
  poi) — all settings-save paths behind WooCommerce/admin screens.
- **`userheat`** — posts the site's own API key to the vendor's analytics endpoint from an
  admin-gated screen. Fixed destination, so §H-1 says not SSRF.
- **9 targets swept to zero entry points.** The gate now warns about that specifically, because
  "no surface" and "the sweep could not see it" look identical. Spot-checked four
  (`easy-add-thumbnail`, `wpcore`, `simpletoc`, `wp-editor-widget`) with a direct grep for
  `wp_ajax`/`wc_ajax`/`admin_post`/`register_rest_route`: genuinely zero. The zeros are real.
