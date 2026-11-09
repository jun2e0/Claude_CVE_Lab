#!/usr/bin/env python3
"""Close UNREAD candidates from mVDP round 20261109 (band 10k-100k, seed 5508321,
--include-scanned; mVDP pool exhausted → scanned targets re-read with full 10-agent fan-out).

Result: 10 targets, 0 submittable confirmed vulns. Two real-but-out-of-scope code bugs
documented in the round report (NOT false positives, but fail the venue CIA/privilege floor):
  - form-vibes analytics/module.php:244-248 raw $wpdb SQLi — manage_options(admin)+nonce only
    (free build has no pro bootstrap → check_permission collapses to manage_options). PR:H → OUT.
    (This exact line is NOT among the scanner candidates; the form-vibes candidates below are FPs.)
  - link-whisper core/Wpil/Export.php ajax_csv — capability-only (no nonce) CSRF → predictable
    web-accessible CSV incl. visitor-IP PII. Editor+ victim precondition; venue mVDP CONDITIONAL
    (CVSS 5.4<6.0, PII-alone rejected) / WPScan multisite-only. Not submitted.
    (The scanner's Export.php candidates are lfi/path_traversal/header_injection/sqli — all FPs:
     filename sanitized to [a-zA-Z0-9], SQL prepared. The CSRF is a different, documented concern.)

Every UNREAD candidate below was adjudicated a false positive by the engine1 10-agent fan-out
deep-read (each agent independently re-derived the attack surface with grep -rn). The per-plugin
reason captures the root cause of the FP cluster.
"""
import sys, os, collections
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
from rt import kb

SLUGS_FILE = os.path.join(os.path.dirname(__file__), "..", "_slugs_mvdp_20261109.txt")
SLUGS = set(open(SLUGS_FILE).read().split())

MANUAL = {"manual", "engine1-manual", "engine1b-manual", "dynamic",
          "engine3-dynamic", "engine3-dynamic+reachability", "engine1-manual+reachability"}

def manual_touch(e):
    if e.get("manual_review") or e.get("dynamic") or e.get("dynamic_verdict"):
        return True
    if e.get("source") == "manual-diagnosis":
        return True
    for h in e.get("history", []):
        if h.get("engine") in MANUAL:
            return True
    return False

# Per-plugin root reason for the FP cluster (from the engine1 fan-out deep-read).
REASON = {
 "link-whisper":
   "engine1 10-agent fan-out, v0.9.8: all $wpdb SQL is prepared or interpolates only "
   "{$wpdb->prefix}/table-name constants (no request data); XSS candidates are "
   "esc_html/esc_attr/esc_url-wrapped or kses-limited post content; php_object_injection "
   "candidates maybe_unserialize DB/admin-stored meta, not request; the ~90 wp_ajax_ handlers "
   "receive user-ID-bound nonces issued ONLY to Editor+ (Base::addMenu manage_categories gate), "
   "so subscriber/contributor cannot forge them; the sole nopriv handler wpil_link_clicked uses "
   "$wpdb->insert(%d/%s format array)+esc_url_raw/sanitize_text_field. Export.php "
   "lfi/path_traversal/header_injection/sqli candidates are FPs (filename sanitized to "
   "[a-zA-Z0-9]; SQL prepared). No unauth/low-priv high-impact path. (The separate ajax_csv "
   "missing-nonce CSRF->PII is documented in the round report as OOS, not a scanner FP.)",
 "wp-accessibility-helper":
   "engine1 fan-out, v0.6.7: every options_write candidate ($_POST->update_option in "
   "admin/pages/wah-admin.php & wah-landmark.php) runs inside add_menu_page/add_submenu_page "
   "callbacks gated manage_options + per-form nonce; WP admin router blocks sub-admins before the "
   "page code runs; all reads escaped at output (wp_kses_post/esc_*). The 2 nonceless AJAX endpoints "
   "(add/remove_contrast_item) are no-ops (static HTML / stub). No low-priv write or read.",
 "press-permit-core":
   "engine1 fan-out, v4.9.1: sqli candidates build IN-lists via implode over array_map('intval',...) "
   "or use PWP::GET_key/GET_int (sanitize_key/intval) — not injectable; bac/xss candidates are "
   "manage_*/bulkRolesEnabled()-gated admin paths (administrator-level) with esc_* output. "
   "0 nopriv, 0 REST. No low-priv privilege boundary crossed.",
 "yith-woocommerce-ajax-navigation":
   "engine1 fan-out, v5.25.0 (free): php_object_injection candidates maybe_unserialize "
   "cache-table/post-meta (DB/admin), not request; rce/lfi candidates not request-driven; xss sinks "
   "esc_url/esc_attr-wrapped (add_query_arg reflected-XSS absent); the SQLi-prone query methods "
   "(get_meta_query/get_orderby) are inert premium-only placeholders in the free build. Preset bac "
   "handlers are manage_woocommerce-nonce-gated on global (ownerless) objects.",
 "woocommerce-product-tabs":
   "engine1 fan-out, v2.1.16: xss candidates reach the_content render but low-priv writes are "
   "wp_kses'd (Product_Editor_Tabs:106) and CPT post_content follows WP's unfiltered_html trust "
   "model (admin/editor only); auth_bypass/bac candidates are save_post handlers backstopped by "
   "core current_user_can('edit_post') + post_type guard, sinks non-HTML (absint/prepared SQL). "
   "No low-priv exploit.",
 "ws-form":
   "engine1 fan-out, LITE v1.12.19: lfi candidates are the PRO-only/unreachable file processor or "
   "api_file_download (realpath-contained + read_submission cap); header_injection candidates strip "
   "CR/LF. Unauth /submit blanks serialized values + persists via bound $wpdb->replace. No reachable "
   "file-read/header-injection exploit.",
 "bold-page-builder":
   "engine1 fan-out, v5.9.11: lfi candidates are require() over glob() of the plugin's own dirs "
   "(no user input); options_write candidate is the edit_post+nonce-gated FE save. The 2 unauth "
   "ignore_nonce grid endpoints feed only WP_Query and emit wp_kses'd public post markup. "
   "No low-priv file/options exploit.",
 "form-vibes":
   "engine1 fan-out, v1.5.3: caldera.php:130 sqli candidate uses $wpdb->prepare for $form_key "
   "(prepared — scanner FP); bricks.php:121 bac candidate is an unauth by-design form-capture hook "
   "that only $wpdb->insert's visitor data (parameterized), no sensitive read/write boundary. "
   "(The real raw SQLi at analytics/module.php:244 is admin-only PR:H, OOS, documented in the "
   "round report — it is NOT this candidate.)",
 "timeline-widget-addon-for-elementor":
   "engine1 fan-out, v1.7.3: the ssrf candidate (cpfm-deactivation-feedback.php:420) posts to a "
   "config/vendor-hardcoded telemetry endpoint (not a request-controlled URL) behind "
   "activate_plugins + nonce. Not SSRF.",
}

def main():
    buckets = collections.defaultdict(list)
    for e in kb.load_findings():
        if e.get("target") not in SLUGS:
            continue
        if str(e.get("status", "")).lower() != "candidate":
            continue
        if manual_touch(e):
            continue
        buckets[e["target"]].append(e)

    total = sum(len(v) for v in buckets.values())
    print(f"UNREAD to close: {total}")
    closed = 0
    miss = 0
    for slug in sorted(buckets):
        reason = REASON.get(slug)
        if not reason:
            print(f"  !! no reason for {slug} — skipping")
            continue
        n = 0
        for e in buckets[slug]:
            f = e.get("file", "")
            line = e.get("line")
            try:
                line = int(line)
            except (TypeError, ValueError):
                line = 0
            res = kb.mark_manual_fp(slug, f, line, reason)
            if res == "ok":
                closed += 1
                n += 1
            else:
                miss += 1
                print(f"     miss {slug} {f}:{line} -> {res}")
        print(f"  {slug}: closed {n}/{len(buckets[slug])}")
    print(f"\nClosed {closed}/{total} (miss {miss}).")

if __name__ == "__main__":
    main()
