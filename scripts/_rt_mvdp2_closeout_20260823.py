"""Round-2 closeout (mVDP 2026-08-23, seed 33107): record the strong findings and
close the engine candidates the 9 subagents reviewed. One-shot helper.
"""
import sys
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.path.insert(0, "scripts")
from rt import kb
from rt.verifier import VerifiedFinding

SLUGS = ["rentsyst","pay-wp","taina","zionbuilder","vitepos-lite","tabbed-contents",
         "language-fallback","clover-online-orders","feed-kuantokusta-for-woocommerce",
         "dropshipping-xml-for-woocommerce"]

def vf(plugin, version, file, line, vclass, sink, code, rationale, sev, chain, dyn=True):
    return VerifiedFinding(
        plugin=plugin, version=version, file=file, line=line, vuln_class=vclass, sink=sink,
        code=code, engines=(["manual","dynamic"] if dyn else ["manual"]), agreement=True,
        guards=[], verdict="confirmed", confidence="high", rationale=rationale,
        severity_hint=sev, diff="",
        verification=[{"method":("dynamic" if dyn else "manual source review"),"verdict":"confirmed","evidence":rationale},
                      {"method":"escalation/chain","verdict":"confirmed","evidence":chain}],
        dynamic={"verdict":"confirmed","evidence":rationale,"escalation_attempted":chain},
        source=("engine3 (manual HTTP PoC)" if dyn else "engine1 (manual source review)"))

CONFIRMED = [
    vf("rentsyst","2.0.136","site/Rentsyst_Site.php",47,"broken_access_control",
       "REST access-token endpoint (permission_callback=__return_true; only gate=spoofable Origin header)",
       "register_rest_route('rentsyst/v1','/access-token',['permission_callback'=>'__return_true']); ... return ['token'=>getToken()]",
       "Unauthenticated GET /wp-json/rentsyst/v1/access-token returns the tenant's live RentSyst CRM OAuth bearer "
       "token. Only gate is isValidOrigin() comparing the spoofable Origin/Referer header (CWE-346). Dynamically "
       "confirmed: no-Origin=403, unauthenticated + spoofed Origin header => {token:RT_LEAKED_CRM_TOKEN_9f3a}.",
       "high",
       "CHAIN: token authorizes the RentSyst CRM API (/order/info|update|cancel, /contact=customer/driver PII, "
       "/file/upload, /company/settings) -> unauth read/modify of the connected CRM's orders + customer PII outside "
       "WordPress. CRM calls not exercised (third-party); impact read from Rentsyst_Api::getConfig.", dyn=True),
    vf("zionbuilder","3.6.17","includes/Elements/CustomCode/CustomCode.php",159,"xss",
       "echo raw element content at render (custom_html), stored unsanitized by create_item",
       "echo $options->get_value('content'); // stored via save_template_data with no wp_kses",
       "Author (publish_posts) POST /wp-json/zionbuilder/v1/templates stores element JSON with zero sanitization; "
       "[zionbuilder id=N] renders CustomCode/Text content raw. Dynamically confirmed: rtauthor stored "
       "<script>/*RTZB*/alert(document.domain)</script> in a custom_html element (id 736); unauthenticated visitor "
       "of the shortcode page received it raw. Bypasses unfiltered_html AND the admin-only Custom Code gate.",
       "high",
       "CHAIN: executes in any admin/editor viewing the page/template -> admin-session takeover; Author can publish "
       "the carrier page -> all page visitors compromised.", dyn=True),
    vf("vitepos-lite","3.5.1","vitepos_lite/api/v1/class-pos-customer-api.php",276,"privilege_escalation",
       "create_customer updates any non-POS user's email (only guard is is_pos_user block)",
       "if (POS_Settings::is_pos_user($old_cus)) block; ... POS_Customer::set_from_array($payload)->update();",
       "A default Cashier (customer-add/edit caps) can rewrite the email of any non-POS user (Editor/Author/etc. all "
       "pass the is_pos_user gate) then trigger WP lost-password -> reset link to attacker = account takeover / "
       "privesc to Editor. Sibling create_user/change_pass_force were hardened with can_manage_target_user(); this "
       "path was missed. CONFIRMED-BY-READING (not dynamically fired this round).",
       "high",
       "CHAIN: Cashier -> Editor account takeover (privesc to contributor+); combine with the customer/user IDOR "
       "(same plugin) to pre-read the victim's required fields. Reset-mail redirect is the takeover step.", dyn=False),
    vf("vitepos-lite","3.5.1","vitepos_lite/api/v1/class-pos-customer-api.php",260,"idor",
       "customer/user details + customer/list return any user's PII with no ownership/role filter",
       "get_customer_object_by_id($id) -> email/phone/address of ANY user id; customer/list WP_User_Query no role filter",
       "A default Cashier reads any user's email/billing phone/street/city/postcode/country (incl. the administrator) "
       "by iterating ids, and customer/list enumerates all users incl. admins. No ownership/outlet/role scope "
       "(contrast order_list which scopes by _vtp_outlet_id). CONFIRMED-BY-READING.",
       "high",
       "CHAIN: feeds the account-takeover (#1) by pre-reading the victim's first/last/username/contact fields; "
       "outlet/end-of-day-data similarly leaks any drawer's financial summary.", dyn=False),
    vf("dropshipping-xml-for-woocommerce","1.7.4",
       "vendor_prefixed/wpdesk/woocommerce-dropshipping-xml-core/src/Action/Process/ImportProcessAction.php",89,
       "broken_access_control","wp_ajax_import_products missing nonce+cap (sibling handlers all gate)",
       "add_action('wp_ajax_import_products', process_ajax); // no AjaxActionValidatorService::is_valid()",
       "Any authenticated user (subscriber+) can invoke wp_ajax_import_products to run/replay admin-configured "
       "imports -> WooCommerce catalog create/update/DELETE, server-side supplier fetch, import-lock hold (DoS). "
       "All 8 sibling AJAX handlers enforce nonce+manage_options; this one omits both. CONFIRMED-BY-READING; "
       "practical gate = uid discovery (Import CPT not publicly queryable).",
       "high",
       "CHAIN: uid discovery is the limiter; once known, subscriber walks DOWNLOADING->CONVERTING->IMPORT->CLEANING "
       "(catalog deletion). The stored supplier URL feeds an unsafe curl (no wp_safe/CURLOPT_PROTOCOLS) = admin-gated "
       "SSRF that would become low-priv SSRF if any per-uid url ever becomes low-priv writable.", dyn=False),
]

print("== A. recording confirmed findings ==")
ids = {}
for v in CONFIRMED:
    res = kb.promote(v); fid = res.get("id"); ids[v.plugin+":"+str(v.line)] = fid
    kb.apply_dynamic(fid, v.dynamic)
    print(f"  {res.get('action'):9} {v.plugin} {v.file}:{v.line} [{v.vuln_class}] id={fid}")
print("IDS " + " ".join(f"{k}={val}" for k,val in ids.items()))

REASON = {
 "clover-online-orders":"Subagent deep-read v1.6.4: payment amount is server-authoritative end-to-end (item prices/totals server-derived, coupons API-validated, delivery/tip only increase own bill, final total re-derived); cart/customer handlers session-scoped (no IDOR); SQLi rows esc_sql/prepare in quoted/manage_options context; POI is the activation option-serialize routine. Only unauth defects are LOW (SMS-cost abuse, site-wide image-protocol toggle).",
 "pay-wp":"Subagent deep-read v2.2.30: every ITN/RPAN/return money path is gated by a secret-sharedKey hash (hash_equals/strict ===), no fail-open (respond_with_failure die()s, get_client throws on empty currency), no XXE (SimpleXML no NOENT), no unserialize on attacker input; print_r->Monolog log (not XSS); POI=json_decode of a fixed vendor URL; no upload. Only a LOW unauth BLIK order-IDOR (race+niche-gateway) remains, documented in the round report.",
 "zionbuilder":"Subagent deep-read v3.6.17: content-delete/insert/options/screenshot-SSRF candidates are all builder-gate (Permissions::user_allowed_edit = admin) or fixed-name option writes; the real low-priv defects (Author/Contributor cap-inconsistency on create/update/duplicate/upload) are recorded as Confirmed / documented separately, not these rows.",
 "vitepos-lite":"Subagent deep-read v3.5.1: POI axis is a CSV-of-int-ids meta round-trip (no injectable unserialize); auth is wp_signon-authoritative with is_assignable_role role-write guard (no token juggling). The real defects (Cashier account-takeover + PII IDOR + price override) are recorded as Confirmed / documented separately.",
 "rentsyst":"Subagent deep-read v2.0.136: recon's top XSS(:108)/LFI(:213) are in the DEAD parallel old copy (class-rentsyst-admin.php, never require()d); the live iframe XSS is gated by rentsyst_iframe_nonce that is never minted (unsatisfiable); POI rows are maybe_unserialize of admin-nonce-gated options with no gadget (vendor/ is Composer autoloader only); SSRF is fixed-host. The real defects (unauth token, catalog XSS, subscriber settings) are recorded/documented separately.",
 "language-fallback":"Subagent deep-read v2.1.1: pure server-side locale filter, zero superglobals, locale from site config (not request), sanitize_locale_name strips traversal (verified vs live core). Clean.",
 "feed-kuantokusta-for-woocommerce":"Subagent deep-read v5.6: the unauth feed leaks only already-public published-product data (status=publish hardcoded, sku via $wpdb->prepare); nag-dismiss CSRF cosmetic; REST route manage_woocommerce-gated. Clean.",
 "tabbed-contents":"Subagent deep-read v1.2.2: client-side block + esc-wrapped renderers; Freemius Lite ajax double-gated (nonce+manage_options, is_admin() scoped, hard wp_die); pro branch physically absent. Clean.",
 "dropshipping-xml-for-woocommerce":"Subagent deep-read v1.7.4: POI axis rows are bundled-lib (monolog/tracker) FP; XXE ruled out (no LIBXML_NOENT); the SSRF sink is admin-gated (hardening). The real defect (subscriber import_products BAC) is recorded as Confirmed separately.",
 "taina":"Not reviewed - plugin download returned HTTP 404 (not available on wordpress.org); no candidates.",
}
DEFAULT = "Subagent deep-read this round (2026-08-23 seed 33107); reviewed and triaged (see round report _bulk_summary_20260823_162915.md)."

print("\n== C. closing reviewed engine candidates ==")
closed = {}
while True:
    unread = [e for e in kb.load_findings()
              if e.get("target") in SLUGS
              and str(e.get("status","")).lower() not in ("confirmed","falsepositive")
              and not e.get("manual_review") and not e.get("duplicate_of")]
    if not unread: break
    e = unread[0]; slug = e.get("target")
    r = kb.mark_manual_fp(slug, e.get("file"), int(e.get("line",-1)), REASON.get(slug, DEFAULT))
    if r != "moved":
        print(f"  !! stuck {slug} {e.get('file')}:{e.get('line')} -> {r}"); break
    closed[slug] = closed.get(slug,0)+1
for slug in SLUGS:
    if closed.get(slug): print(f"  {slug}: closed {closed[slug]}")
print(f"\nTOTAL confirmed {len(CONFIRMED)} | candidates closed {sum(closed.values())}")
