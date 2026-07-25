# Round 51 — standard pool (recently-updated / random) + engine2 · 0 confirmed

- **Date:** 2026-07-26
- **Pool:** `pick_targets.py --count 30 --min 1000 --max 50000 --all --browse updated --random --seed 51`
- **Recon:** engine0 / 1b / 4 + **engine2 (semgrep) ON** — 114 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0, CVE-DD=0)**
  — 0 Confirmed · 113 manual-reviewed FP · 1 kept as an annotated Candidate · 5 auto-FP spot-checked

## Outcome (first)

**No submittable vulnerability.** The round's one substantial lead — `vikbooking` — looked serious
statically and was **disproved dynamically**. That disagreement is the most useful thing this round
produced, and it is recorded in full rather than smoothed over.

## The near-miss: vikbooking 1.8.14

**Static picture (looks bad).** `vikbooking.php:203-204` registers `wp_ajax_nopriv_vikbooking` →
`handle_vikbooking_ajax()` → `VikBookingBody::getHtml()` → `process()`, which builds a controller via
`JController::getInstance('VikBooking', VIKBOOKING_BASE)`. That resolver picks the folder with
`$folder = $app->isAdmin() ? 'admin' : 'site'` — and on `admin-ajax.php` the application does **not**
use `is_admin()`; it reads the client from a **request parameter that defaults to `administrator`**:

```php
// libraries/adapter/application/application.php:99-110
if ($pagenow !== 'admin-ajax.php') {
    $this->name = is_admin() && $pagenow != 'admin-post.php' ? 'administrator' : 'site';
} else {
    $this->name = $this->input->get('vik_ajax_client', 'administrator');   // ← default
}
```

I then swept `admin/controller.php`: **257 public tasks** — 103 with an `authorise()`/nonce check, 128
with neither check nor write, and **26 that write with no `authorise()` in the method body**
(`getbookingsinfo`, `alterbooking`, `searchcustomer`, `exportcustomerslaunch`, `csvexportlaunch`,
`sendcustomemail`, `do_refundtn`, …).

**Dynamic picture (it does not hold).** Every probe was refused — guarded and unguarded tasks alike:

| caller | request | result |
|---|---|---|
| anonymous (empty cookie jar) | `task=searchcustomer&kw=a&nopin=1` | **303 → `index.php`**, empty body — task never ran |
| anonymous | `orphanscount`, `donut_charts_data`, guarded `removeorder` | same 303 |
| anonymous | same, plus `option=com_vikbooking` / `page=vikbooking` | same 303 |
| **Subscriber** (`manage_options=no`) | unguarded *and* guarded tasks | **403 "You are not authorised to access this resource."** |
| control | `vik_ajax_client=site` | **200**, real site-controller JSON — the dispatcher works |

So an effective admin-access gate exists upstream of the per-task checks. **I could not pinpoint the
exact line within this round's budget** — `JERROR_ALERTNOAUTHOR` appears in many per-task checks and in
`libraries/mvc/admin/controllers/override.php:52-58`, none of which serves these requests — and that
gap is recorded rather than papered over.

**The methodological lesson, which is the real output here:** my "count `authorise()` per method" sweep
was the **wrong unit of analysis**. The gate was upstream, so per-method counting overstated exposure by
26 tasks. A static sweep produces a hypothesis, not a finding — the same discipline that R47's
instawp-connect script FP should already have taught me.

It is kept as an annotated Candidate rather than closed, because the 26 unguarded write tasks are real
and the only thing in front of them is one upstream gate on a path whose client is chosen by a
**request parameter defaulting to `administrator`**. If that gate is ever relaxed or moved, exposure is
immediate and large.

## Chased and disproved

- **`social-pug` 1.36.3.1** — `dpsp_ajax_lite_save_and_activate_license` is registered for **both**
  `wp_ajax_` and `wp_ajax_nopriv_` (`:295-296`) and its handler checks **only a nonce**, no capability,
  before `update_option('dpsp_settings')` / `update_option('mv_grow_license')`. Not crossable: that
  nonce is minted only in `view-footer-unlock-features.php`, rendered exclusively by the plugin's
  capability-gated admin submenus, and WP nonces bind to the user — which also makes the `nopriv`
  registration pointless.
- **`contact-form-to-db` 1.7.5** — of the three AJAX actions, `cntctfrmtdb_show_attachment` (`:2322`) is
  the only one **without** `check_ajax_referer`. I read it specifically because that inconsistency has
  produced real findings before — it is a Pro-upsell stub that echoes a fixed "available in Pro"
  placeholder and `die()`s, touching no message data. *Recorded but not filed:* the manager screen sits
  at `edit_posts`, so a Contributor can read stored submissions — PII alone, explicitly outside
  Patchstack scope and too thin for WPScan by itself.
- **`disco` 1.4.4** — `wp_ajax_nopriv_your_method` is literal scaffolding shipped in the release. Read
  rather than assumed: it returns a hardcoded `array('message' => 'Saved', 'ID' => 1)` and touches
  nothing. Sloppy (boilerplate name in WordPress's global AJAX namespace) but not a vulnerability.
- **`ai-alt-text-generator` 2.5.4** — `generate_alt_text` is `nopriv`-registered twice, but both
  handlers require `wp_verify_nonce($_POST['nonce'], 'alt_gen_ajax_nonce')`, minted only on
  capability-gated admin screens; the attachment id is `absint()`'d and the URL comes from
  `wp_get_attachment_url()`.
- **`info-cards`** (nonce-checked public read of published posts), **`wp-postratings`** (the `nopriv`
  rating endpoint *is* the feature; ints cast, duplicate voting limited by the configured logging
  method), **`gridlist-view-for-woocommerce`** (BeRocket vendor bundle; the flagged `setcookie` writes
  the visitor's own view preference), **`podlove`**, **`ditty-news-ticker`** (EDD licensing SDK),
  **`responsive-add-ons`**, **`windpress`**, **`wired-impact-volunteer-management`**,
  **`jsm-show-user-meta`**, plus the 16 T3 plugins.

## Note on yield

Zero confirmed across 114 candidates is a normal draw. What this round is worth keeping for is the
vikbooking static-vs-dynamic split: a request-parameter-selected admin controller with 26 unguarded
write tasks that is nevertheless not reachable, and the reminder that a per-method guard count is a
hypothesis to test, not a result to report.

## Hygiene

Test subscriber deleted, `debug.log` truncated, `WP_DEBUG` reverted, all plugins deactivated.
