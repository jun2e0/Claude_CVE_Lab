"""Round closeout (mVDP 2026-08-23, seed 20823): record the 4 dynamically-confirmed
findings (with §I chaining) and close the engine candidates the 10 subagents reviewed.

One-shot helper for this round. Uses rt.kb public API only.
"""
import sys, io
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.path.insert(0, "scripts")
from rt import kb
from rt.verifier import VerifiedFinding

SLUGS = [
    "quick-contact-form", "woo-mini-cart-drawer", "rolemaster-suite",
    "advanced-post-manager", "tailored-tools", "ebook-store",
    "a1post-bg-shipping-for-woocommerce", "highlight-and-share",
    "free-shipping-hide-other-methods-woo", "depart-deposit-and-part-payment-for-woo",
]

# ---- A. the 4 dynamically-confirmed findings ---------------------------------
def vf(plugin, version, file, line, vclass, sink, code, rationale, sev, chain):
    return VerifiedFinding(
        plugin=plugin, version=version, file=file, line=line, vuln_class=vclass,
        sink=sink, code=code, engines=["manual", "dynamic"], agreement=True,
        guards=[], verdict="confirmed", confidence="high", rationale=rationale,
        severity_hint=sev, diff="",
        verification=[
            {"method": "dynamic", "verdict": "confirmed", "evidence": rationale},
            {"method": "escalation/chain", "verdict": "confirmed", "evidence": chain},
        ],
        dynamic={"verdict": "confirmed", "evidence": rationale,
                 "escalation_attempted": chain},
        source="engine3 (manual HTTP PoC, remote-attacker)")

CONFIRMED = [
    vf("a1post-bg-shipping-for-woocommerce", "1.6.1", "a1post-shipping-woo.php", 58,
       "broken_access_control", "WC_Order label fetch (no order-ownership check)",
       "$order = new WC_Order($order_id); ... echo base64_decode($d->lbl);",
       "a1post_window_print (admin_init, gated ONLY by is_user_logged_in) lets any customer "
       "fetch ANY order's A1POST shipping-label PDF (name/address/phone) via "
       "?action=x&a1post_batch=<id> on admin-ajax.php. Dynamically confirmed cross-account "
       "retrieval as rtcustomer against victim order 730; unauth control blocked.",
       "high",
       "CHAIN: $_GET['a1post_batch'] is explode(',',...) -> one request ?a1post_batch=730,731,... "
       "harvests the whole store's shipment labels = bulk customer-PII exfiltration (single-order "
       "IDOR escalates to full customer-base PII)."),
    vf("depart-deposit-and-part-payment-for-woo", "1.0.10", "inc/deposit-front-end.php", 1449,
       "broken_access_control", "order meta write (validates token owner, NOT order owner)",
       "$order = wc_get_order($order_id); $order->update_meta_data('_depart_auto_payment_token_id',$token_id);",
       "depart_set_order_auto_payment validates the payment TOKEN owner but never the ORDER owner. "
       "Any customer, using their own token id + the _depart_nonce localized to every logged-in user, "
       "rebinds/strips the auto-payment token on ANY customer's deposit order. Dynamically confirmed: "
       "as rtcustomer, method=remove stripped victim order 730 token (111->''), method=add grafted "
       "attacker token (''->'1'); unauth control blocked.",
       "high",
       "CHAIN: remove -> victim's scheduled balance auto-charge silently fails (fulfilment sabotage); "
       "add -> attacker's token drives the later charge (cross-charge/order failure). Both verified. "
       "Order_id is enumerable -> applies to the whole store's deposit orders."),
    vf("a1post-bg-shipping-for-woocommerce", "1.6.1", "a1post-shipping-woo.php", 158,
       "privilege_escalation", "update_option($_POST key, no allowlist)",
       "foreach ($_POST as $key => $value) { if (get_option($key) != $value) update_option($key, $value); }",
       "a1post_admin_settings_page writes EVERY posted key as a WP option with no allowlist "
       "(gate: manage_woocommerce + nonce). A shop_manager (no manage_options) posts "
       "default_role=administrator + users_can_register=1. Dynamically confirmed: options flipped "
       "(subscriber->administrator, 0->1) as rtshopmgr.",
       "high",
       "CHAIN: verified end-to-end - after the option write, an UNAUTHENTICATED visitor self-registered "
       "via the public form and received role=administrator = full site takeover. Lab restored."),
    vf("tailored-tools", "3.0.2", "includes/class.forms.php", 809,
       "xss", "echo unescaped option value (email.to) in value= attribute",
       "value=\"<?php echo $this->opts['email']['to']; ?>\"",
       "ContactForm settings page (index.php?page=contact_form_opts, add_submenu_page cap=edit_posts) "
       "saves $_POST via stripslashes_deep with NO sanitize, then echoes each option raw (no esc_attr). "
       "A contributor stores \"><script>...; dynamically confirmed stored raw and re-rendered "
       "unescaped (attribute break-out).",
       "medium",
       "CHAIN: executes in any Editor/Administrator browser that opens the settings page -> admin-session "
       "takeover (create admin / plant backdoor via the victim's nonce). Contributor->admin."),
]

print("== A. recording confirmed findings ==")
confirmed_ids = []
for v in CONFIRMED:
    res = kb.promote(v)
    fid = res.get("id")
    confirmed_ids.append(fid)
    # fold the dynamic verdict so status=Confirmed and the chain is stored where the gate reads it
    kb.apply_dynamic(fid, v.dynamic)
    print(f"  {res.get('action'):9} {v.plugin} {v.file}:{v.line} [{v.vuln_class}] id={fid} siblings={len(res.get('siblings',[]))}")

# ---- C. close the engine candidates the subagents reviewed -------------------
REASON = {
 "ebook-store": ("Subagent deep-read v6.21 (post-remediation release): the 3 real unserialize() sinks all "
   "reconstruct wp_upload_bits() result arrays - no attacker-controlled serialized string is ever written to "
   "those meta keys (no POI); the 19 'POI axis' rows are bundled-lib noise (TCPDF/FPDI/Stripe); downloads use "
   "hash_equals() on high-entropy keys (prior anon-download IDOR fixed); Stripe/Adyen/PayPal webhooks are "
   "signature/HMAC-verified with server-derived amounts; both uploads gated by edit_post + extension==format + "
   "magic-byte checks; path_traversal/lfi/file_delete rows are admin-only (manage_options) template/tools paths "
   "with escapeshellarg. No request-reachable defect at these lines."),
 "highlight-and-share": ("Subagent deep-read v6.0.1: SSRF sinks target fixed hosts "
   "(recaptchaenterprise.googleapis.com / challenges.cloudflare.com), attacker controls only the request body, "
   "body not returned -> not SSRF. The 2 nopriv handlers (ajax_send_has_email / social_modal) are captcha + "
   "rate-limit gated and write nothing sensitive. Admin handlers are manage_options+nonce."),
 "a1post-bg-shipping-for-woocommerce": ("Subagent deep-read v1.6.1: $e at :49 is one of two fixed literal "
   "strings ('posts-filter'/'wc-orders-filter'), not attacker-controlled -> not XSS; the outbound wp_remote_* "
   "target the hardcoded host api.a1post.bg (query/body only) -> not SSRF. The real a1post defects (customer "
   "order-IDOR at :58, shop_manager privesc at :158) are recorded as Confirmed separately."),
 "depart-deposit-and-part-payment-for-woo": ("Subagent deep-read v1.0.10: ppc-create-order/depart_modify_cart_data "
   "(:93) is unauth+unguarded but only re-derives the deposit server-side and mutates the CALLER'S OWN cart "
   "session - no cross-user effect, no client-supplied amount; file_get_contents('php://input') is a literal "
   "stream read. The real depart defects (customer order-token IDOR at :1449, arbitrary-order reminder email at "
   ":948, fail-open-nonce admin CSRF) are handled separately."),
 "tailored-tools": ("Subagent deep-read v3.0.2: reflected date params pass through date('...',strtotime()) so "
   "output is a safe date charset (no XSS/SQLi); most echo candidates are esc_attr/esc_textarea-wrapped or "
   "developer-defined option values; @unserialize at :1110 is unreachable (json_decode-first, logs always JSON). "
   "The real defect (contributor stored XSS at :809) is recorded as Confirmed; the process_upload sink is "
   "config+TOCTOU-race gated (documented in the round report)."),
 "advanced-post-manager": ("Subagent deep-read v4.5.5: call_user_func callbacks come from developer field-config "
   "(not request), wp_handle_upload enforces the core MIME/ext allowlist (test_form only disables the form-nonce), "
   "print_r goes to error_log. The real defects (contributor arbitrary post deletion / POI in "
   "update_or_delete_saved_filters / init_active) require a host plugin to call tribe_setup_apm() - standalone "
   "APM never registers them (reachability hold documented in the round report), so no dynamically-confirmed row."),
 "rolemaster-suite": ("Subagent deep-read v1.1.3: role/cap CRUD is entirely behind manage_options REST "
   "permission_callback; the admin_init role-creation grants caps to the editor/administrator roles generically "
   "(not the caller). No unauth/low-priv path, no IDOR."),
 "woo-mini-cart-drawer": ("Subagent deep-read v4.0.9: the framework-registered nopriv cart AJAX are self-scoped "
   "to the caller's own WC session (no request-supplied price, no cross-user reach); admin settings/installer "
   "paths are activate_plugins+nonce gated; dev-mode nonce bypass inert unless WP_DEBUG."),
 "quick-contact-form": ("Subagent deep-read v8.2.7: these candidates live in the DEAD duplicate top-level tree "
   "(settings.php/messages.php/options.php) which is never require()d - only legacy/* loads, and it is hardened "
   "(upload double-gated by allowed-type validator + core test_type; dispatcher calls fixed functions; admin "
   "viewer tab allowlisted + nonce-gated). post-smtp SSRF/print_r are hardcoded-host / error_log."),
 "free-shipping-hide-other-methods-woo": ("Subagent deep-read v3.0: no request-reachable surface - pure "
   "server-side WC shipping-method filter; all trust decisions delegate to WC core and admin-only "
   "(manage_woocommerce) instance settings; no superglobals, no AJAX/REST/shortcode."),
}
DEFAULT = "Subagent deep-read this round; reviewed and triaged as a false positive / not request-reachable (see round report _bulk_summary_20260823_124517.md)."

print("\n== C. closing reviewed engine candidates ==")
closed = {}
# iterate repeatedly: mark_manual_fp closes one record per (target,file,line); loop until stable
while True:
    unread = [e for e in kb.load_findings()
              if e.get("target") in SLUGS
              and str(e.get("status", "")).lower() not in ("confirmed", "falsepositive")
              and not e.get("manual_review") and not e.get("duplicate_of")]
    if not unread:
        break
    e = unread[0]
    slug = e.get("target")
    reason = REASON.get(slug, DEFAULT)
    r = kb.mark_manual_fp(slug, e.get("file"), int(e.get("line", -1)), reason)
    if r != "moved":
        # avoid infinite loop on a stuck record
        print(f"  !! stuck {slug} {e.get('file')}:{e.get('line')} -> {r}; breaking")
        break
    closed[slug] = closed.get(slug, 0) + 1

for slug in SLUGS:
    if closed.get(slug):
        print(f"  {slug}: closed {closed[slug]} FP")
print(f"\nTOTAL confirmed recorded: {len(confirmed_ids)}  |  candidates closed: {sum(closed.values())}")
print("confirmed_ids: " + " ".join(confirmed_ids))
