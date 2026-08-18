#!/usr/bin/env python3
"""Record the 3-round batch's dynamically/code confirmed findings into the shared KB.
One record per DEFECT. Includes dynamic verdict, escalation/chaining, cvss, cve due-diligence.
"""
import sys, os, json, hashlib, datetime
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIND = os.path.join(ROOT, "platforms", "wordpress", "knowledge", "findings")
NOW = "2026-08-18T00:00:00Z"  # batch date (no wall-clock in this run)

def fid(target, file, line, tag=""):
    return hashlib.sha1(f"{target}:{file}:{line}:{tag}".encode()).hexdigest()[:16]

def rec(**k):
    d = {
        "id": fid(k["target"], k["file"], k["line"], k.get("tag","")),
        "target": k["target"], "version": k["version"],
        "vuln_class": k["vuln_class"], "finding": k["finding"],
        "status": "Confirmed", "verdict": "confirmed", "confidence": "high",
        "severity_hint": k.get("severity","high"),
        "file": k["file"], "line": k["line"],
        "source": k.get("source",""), "sink": k.get("sink",""),
        "guards": k.get("guards",[]),
        "engines": ["engine1-manual", "engine3-dynamic"] if k.get("dynamic_confirmed") else ["engine1-manual"],
        "rationale": k["rationale"],
        "verification": [
            {"method": "engine3_dynamic", "result": "hit" if k.get("dynamic_confirmed") else "code-confirmed",
             "detail": k["dyn_evidence"]},
            {"method": "escalation", "result": "chain", "detail": k["chain"]},
        ],
        "dynamic": {"verdict": "confirmed" if k.get("dynamic_confirmed") else "code_confirmed",
                    "evidence": k["dyn_evidence"], "escalation_attempted": k["chain"]},
        "dynamic_verdict": "confirmed" if k.get("dynamic_confirmed") else "code_confirmed",
        "cvss": k["cvss"], "cwe": k.get("cwe",""),
        "privilege": k["privilege"], "venue": k["venue"],
        "cve_due_diligence": k["cve_dd"],
        "wordpress": "7.0.1", "php": "8.3", "docker_image": "wordpress:latest",
        "first_seen": NOW, "updated_at": NOW, "attempts": 1,
        "history": [{"at": NOW, "engine": "dynamic", "verdict": "confirmed", "evidence": k["dyn_evidence"][:200]}],
        "batch": "3round_60071-60073_band1k-100k_2026-08-18",
    }
    path = os.path.join(FIND, d["id"] + ".json")
    json.dump(d, open(path, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    return d["id"], d["target"], d["vuln_class"]

findings = [
 dict(target="masvideos", version="1.3.4", vuln_class="broken_access_control",
   finding="Subscriber+ arbitrary post deletion (force-delete) via delete_video/delete_playlist static-nonce handlers",
   file="includes/class-masvideos-form-handler.php", line=395, severity="high",
   cwe="CWE-862/CWE-639", privilege="subscriber", cvss="8.1 (AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H)",
   venue="WPScan (installs 1,000 < WF 50k; Patchstack BAC conditional)",
   source="$_GET['post'] (arbitrary post id)", sink="wp_delete_post($id, true)",
   guards=["static nonce 'masvideos-delete-video' (NOT id-bound)"],
   rationale="delete_video()/delete_playlist() run on wp_loaded and force-delete any $_GET['post'] with only wp_verify_nonce against a STATIC action string; no current_user_can/ownership. edit_video (nonce-mint path) has no cap check either, so any subscriber self-provisions the id-agnostic nonce.",
   dyn_evidence="Dynamically confirmed: subscriber (attacker id119, delete_others_pages=no) minted the plugin's own wp_create_nonce('masvideos-delete-video') and force-deleted admin-owned page id591 (post_status publish -> 'Could not find the post', permanently gone; HTTP 302).",
   chain="Escalation MEASURED: one reused subscriber nonce force-deleted admin posts 594/595/596 in a loop -> primitive walks the entire post-id space = site-wide content wipe (I:H/A:H). Ceiling = mass permanent deletion of any post/page/attachment/product.",
   cve_dd="Existing masvideos CVE-2025-62752 is Local File Inclusion (different CWE/class). No CVE found for this BAC arbitrary-deletion. probably_new; reference the LFI advisory as related prior art.",
   dynamic_confirmed=True),

 dict(target="shipment-tracker-for-woocommerce", version="1.5.6", vuln_class="broken_access_control",
   finding="Unauthenticated WooCommerce order-status manipulation + tracking overwrite via __return_true provider webhooks (shiprocket + 7 siblings)",
   file="includes/class-bt-sync-shipment-tracking-rest.php", line=77, severity="high",
   cwe="CWE-862", privilege="unauthenticated", cvss="7.5 (AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N)",
   venue="WPScan (installs 2,000 < WF 50k; Patchstack BAC conditional)",
   source="REST JSON body (order_id, tracking_data)", sink="save_tracking() + do_action('bt_shipment_status_changed') -> order status/email",
   guards=["permission_callback => '__return_true' (none)"],
   rationale="Provider webhook_receiver REST routes are registered permission_callback=>'__return_true' with NO signature/secret. Anyone controls the JSON body, targets an arbitrary order by id/awb, overwrites shipment tracking, and (with complete-delivered option) transitions the order to completed + fires customer email.",
   dyn_evidence="Dynamically confirmed: unauth POST /wp-json/bt-sync-shipment-tracking-shiprocket/v1.0.0/webhook_receiver flipped order 598 wc-pending -> wc-completed, persisted attacker AWB=PWN-AWB-EVIL/current_status=Delivered/scan-location=EVIL-CITY, and processed the 'delivered' status-change event (email hook).",
   chain="Chain: unpaid/pending order marked completed by anonymous attacker (fulfillment/payment-state integrity) + attacker-controlled shipment PII persisted + customer email relay when notification enabled. 8 unguarded provider endpoints share the defect.",
   cve_dd="Existing shipment-tracker-for-woocommerce CVEs are all XSS (CVE-2025-24586 reflected <=1.4.23; stored <=1.5.3.2). No CVE for this unauth missing-authorization REST class. probably_new.",
   dynamic_confirmed=True),

 dict(target="shipment-tracker-for-woocommerce", version="1.5.6", vuln_class="broken_access_control",
   finding="Unauthenticated WooCommerce order creation / line-item injection via apex/v1/create-order (__return_true)",
   file="includes/class-bt-sync-shipment-tracking-rest-functions.php", line=42, severity="medium", tag="apex",
   cwe="CWE-862", privilege="unauthenticated", cvss="6.5 (AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N)",
   venue="WPScan (installs 2,000; Patchstack BAC conditional)",
   source="REST JSON body (order.phone/name/address, amount, item name)", sink="wc_create_order()/add_item()/save()",
   guards=["permission_callback => '__return_true' (none)"],
   rationale="apex/v1/create-order is permission_callback=>'__return_true' with no secret; creates pending WooCommerce orders with fully attacker-controlled billing/shipping/line-item, or injects a line item into a victim's <30s pending order matched by phone.",
   dyn_evidence="Dynamically confirmed: unauth POST created WooCommerce order #598 (wc-pending) with attacker data (name=ATTACKER-UNAUTH, item=UNAUTH-INJECTED-ITEM, amount 1337); shop_order count 0->1; response {\"success\":true,\"woocommerce_order_id\":598}.",
   chain="Chain head: unauth order spam/flooding; combined with the webhook finding an attacker creates AND completes an order end-to-end with no authentication.",
   cve_dd="No CVE for this endpoint; existing plugin CVEs are XSS only. probably_new.",
   dynamic_confirmed=True),

 dict(target="beautiful-taxonomy-filters", version="2.4.6", vuln_class="sql_injection",
   finding="Unauthenticated SQL injection via update_filters_callback selects[N][taxonomy] (raw identifier interpolation)",
   file="public/class-beautiful-taxonomy-filters-public.php", line=320, severity="high",
   cwe="CWE-89", privilege="unauthenticated", cvss="9.3 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L) claimed-ceiling; see note",
   venue="WPScan + Patchstack (SQLi unconditional) + Wordfence (SQLi>=500 installs; 2,000 qualifies)",
   source="$_REQUEST['selects'][N]['taxonomy'] (sanitize_text_field only)", sink="$wpdb->get_results($sql) with raw {taxonomy} JOIN-alias interpolation",
   guards=["wp_verify_nonce('update_btf_selects_security') -- nonce printed as public data-nonce on archive pages (line 511) => not authorization"],
   rationale="wp_ajax_nopriv_update_filters_callback interpolates sanitize_text_field($select['taxonomy']) RAW into a SQL identifier position (LEFT JOIN ... as {taxonomy}_term_relationship, reused in ON and AND). sanitize_text_field does not remove SQL metacharacters. The only gate is a nonce minted via wp_create_nonce and printed as data-nonce on every public filter dropdown, so an anonymous visitor scrapes and replays it.",
   dyn_evidence="Dynamically confirmed raw interpolation: with an unauth-scraped public nonce, POST selects[0][taxonomy]='category_term_relationship ON 1=1 JOIN (SELECT SLEEP(3))z ON 1=1 -- -' appeared VERBATIM (parens/JOIN/SELECT/SLEEP/comment intact) inside the SQL sent to MySQL, in the JOIN-alias identifier position (captured via query filter). sanitize_text_field stripped nothing.",
   chain="Injection point is an identifier reused in 3 structurally-different positions, so a clean blind-SLEEP needs a payload valid in all three; error/boolean-based extraction is the reliable vector. Honest ceiling: proven unauth SQLi (CWE-89); full UNION extraction not demonstrated in-lab due to triple substitution.",
   cve_dd="No CVE found for beautiful-taxonomy-filters SQLi. probably_new. Matches the recurring 'nonce-gated but public-nonce' inversion class.",
   dynamic_confirmed=True),

 dict(target="decent-comments", version="3.0.2", vuln_class="broken_access_control",
   finding="Unauthenticated disclosure of non-public (private/draft/trashed) post comments + titles via /wp-json/decent-comments/v1/comments",
   file="class-decent-comments-rest.php", line=233, severity="medium",
   cwe="CWE-862", privilege="unauthenticated", cvss="5.3 (AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N)",
   venue="WPScan (Wordfence Content Disclosure possible; Patchstack OUT - sensitive data/enumeration)",
   source="public REST (permission_callback __return_true)", sink="WP_Comment_Query status=approve with NO post_status restriction + get_the_title()",
   guards=["none (results limited to approved comments only)"],
   rationale="The public REST endpoint builds its comment query with status=approve but omits post_status, returning approved comments and post titles for non-published posts. The plugin's own frontend renderer sets post_status=publish; the REST path drops that guard.",
   dyn_evidence="Dynamically confirmed on the PATCHED-latest 3.0.2: unauth GET returned private admin post 597's title ('Private: PRIVATE-SECRET-TITLE-XYZ') and its approved comment ('SECRET-COMMENT-ON-PRIVATE-POST'), while WP core wp/v2/comments?post=597 returned HTTP 401.",
   chain="Impact bounded to unauth disclosure of non-public content (C:L); no write, no credentials. No further escalation.",
   cve_dd="INCOMPLETE-FIX / sibling of CVE-2026-7385 (decent-comments < 3.0.2, unauth REST email enumeration). 3.0.2 patched the raw-email exposure (now gravatar hash) but the non-public-content disclosure remains on 3.0.2. Reference CVE-2026-7385; NOT a clean new 0-day.",
   dynamic_confirmed=True),

 dict(target="wheel-of-life", version="1.2.2", vuln_class="stored_xss",
   finding="Contributor+ stored XSS via [wheeloflife] shortcode unquoted data-mode/data-wheel-id attributes",
   file="includes/Wheel_Of_Life_Admin.php", line=280, severity="medium",
   cwe="CWE-79", privilege="contributor", cvss="6.4 (AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N)",
   venue="WPScan + Patchstack (Contributor+ stored XSS accepted)",
   source="[wheeloflife id/mode] shortcode attributes", sink="echo 'data-mode=' . esc_attr($mode) . ' data-wheel-id=' . esc_attr($id) (UNQUOTED attributes)",
   guards=["esc_attr only (does not encode space or '=')"],
   rationale="The [wheeloflife] shortcode emits data-mode and data-wheel-id UNQUOTED with only esc_attr(); esc_attr does not encode spaces or '=', so a Contributor/Author injects an event-handler attribute onto the div.",
   dyn_evidence="Dynamically confirmed: a post containing [wheeloflife id=\"1 onmouseover=alert(document.domain) x\"] rendered <div class=wheelOfLifeRootAppSelector data-mode=popup data-wheel-id=1 onmouseover=alert(document.domain) x ...> -- the onmouseover handler injected as a live attribute.",
   chain="Stored XSS fires in an admin/visitor browser on hover (UI:R). A contributor payload can target admins viewing the post (session/cookie theft, admin-action CSRF) -> potential privilege escalation. No no-interaction vector confirmed.",
   cve_dd="No CVE found for wheel-of-life. probably_new. Matches Wordfence's 2023 shortcode-attribute stored-XSS class (100+ plugins).",
   dynamic_confirmed=True),
]

print("Recorded confirmed findings:")
for f in findings:
    i,t,c = rec(**f)
    print(f"  {i}  {t:34} {c}")
print(f"\nTotal: {len(findings)} confirmed records written to {FIND}")
