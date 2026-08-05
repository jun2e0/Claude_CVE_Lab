#!/usr/bin/env python
"""Record Mailchimp for WooCommerce unauthenticated cart takeover via predictable mc_cart_id."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import kb  # noqa: E402
from rt.verifier import VerifiedFinding  # noqa: E402

vf = VerifiedFinding(
    plugin="mailchimp-for-woocommerce",
    version="6.1.1",
    file="includes/class-mailchimp-woocommerce-service.php",
    line=877,
    vuln_class="broken_access_control",
    sink="init:handleCampaignTracking -> getCart($_GET['mc_cart_id']) -> setWooSession('cart', ...)",
    code=(
        "handleCampaignTracking() (hooked on init for every request, class-mailchimp-woocommerce.php:409): "
        "if (isset($_GET['mc_cart_id'])) { $cart = $this->getCart($_GET['mc_cart_id']); "
        "$this->user_email = $cart->email; mailchimp_set_cookie('mailchimp_user_email', $this->user_email...); "
        "$this->setWooSession('cart', unserialize($cart->cart)); }"
    ),
    engines=["engine1-manual", "engine3-dynamic"],
    agreement=True,
    guards=[],
    verdict="likely_true_positive",
    confidence="high",
    severity_hint="medium",
    source="$_GET['mc_cart_id']",
    rationale=(
        "The saved-cart record is addressed by mc_cart_id, and that identifier is NOT a secret: rows are "
        "keyed with mailchimp_hash_trim_lower($email) = md5(trim(strtolower($email))) (bootstrap.php:1589), "
        "so anyone who knows a customer's e-mail address can compute the id. handleCampaignTracking() runs on "
        "the init hook for EVERY request including unauthenticated ones, performs no ownership check, and on "
        "a match (a) sets the mailchimp_user_email cookie to the row's e-mail and (b) writes the row's stored "
        "cart into the requester's own WooCommerce session via setWooSession('cart', unserialize($cart->cart)). "
        "The hook is registered whenever the service is activated, and the gate for that is "
        "MailChimp_WooCommerce_Options::isConfigured(), which in 6.1.1 is `return true;` with the real check "
        "commented out (class-mailchimp-woocommerce-options.php:245-249) - so this is live even on an install "
        "that has never been connected to a Mailchimp account. Follow-on (code-level, not measured here): "
        "getCurrentUserEmail() falls back to getEmailFromSession(), which is just the mailchimp_user_email "
        "COOKIE, and handleCartUpdated()/trackPartiallySubmittedCart() then UPDATE the row WHERE id = "
        "md5(that e-mail) - i.e. the same identifier weakness also permits overwriting a victim's saved cart."
    ),
    diff=(
        "--- a/includes/class-mailchimp-woocommerce-service.php\n"
        "+++ b/includes/class-mailchimp-woocommerce-service.php\n"
        "@@\n"
        "         if (isset($_GET['mc_cart_id']) && !isset($_GET['removed_item'])) {\n"
        "-            if (($cart = $this->getCart($_GET['mc_cart_id'])) && !empty($cart)) {\n"
        "+            // mc_cart_id is md5(e-mail) and therefore guessable by anyone who knows the address.\n"
        "+            // Require a signed campaign token instead, and bind it to the row:\n"
        "+            $token = isset($_GET['mc_cart_sig']) ? (string) $_GET['mc_cart_sig'] : '';\n"
        "+            $expected = hash_hmac('sha256', (string) $_GET['mc_cart_id'], wp_salt('auth'));\n"
        "+            if (!$token || !hash_equals($expected, $token)) {\n"
        "+                return;\n"
        "+            }\n"
        "+            if (($cart = $this->getCart($_GET['mc_cart_id'])) && !empty($cart)) {\n"
    ),
    verification=[{
        "method": "engine1_manual_review",
        "result": "hit",
        "detail": "row addressed by md5(e-mail) with no ownership check on an unauthenticated init hook",
    }],
)

status = kb.record(vf, context={
    "wordpress": "7.0.1", "php": "8.3.32",
    "docker_image": "wordpress:latest", "os": "Windows 11",
})
entry_id = vf.fingerprint()
print("recorded:", status, entry_id)

dyn = {
    "verdict": "confirmed",
    "method": "engine3-dynamic+escalation",
    "evidence": (
        "Lab: WP 7.0.1 / PHP 8.3.32 / MySQL 8.0.46, WooCommerce 10.9.4, mailchimp-for-woocommerce 6.1.1, "
        "NO Mailchimp account connected (mailchimp_is_configured() measured as FALSE, and the campaign hook "
        "was still registered - verified by walking $wp_filter['init'] and finding "
        "MailChimp_Service::handleCampaignTracking at priority 10). "
        "Seeded one victim row in wp_mailchimp_carts: email=victim@example.test, "
        "id=f7242c05c682fc40ceb2637161db3beb (= md5 of that address), cart = a WooCommerce cart array holding "
        "product 446 ('RT Test Product') x3. "
        "CONTROL: GET /?mc_cart_id=<md5 of nobody@example.test> from a cookie-less client -> NO "
        "mailchimp_user_email Set-Cookie header (0 matches). "
        "ATTACK: GET /?mc_cart_id=f7242c05c682fc40ceb2637161db3beb from a cookie-less client -> HTTP 200 with "
        "'Set-Cookie: mailchimp_user_email=victim%40example.test' plus a fresh wp_woocommerce_session cookie. "
        "Following that same session, /?wc-ajax=get_refreshed_fragments returned a mini-cart containing "
        "'RT Test Product' - i.e. the VICTIM'S saved cart was loaded into the anonymous attacker's session. "
        "So the measured impact is (1) a customer-existence oracle keyed on an e-mail address and (2) "
        "disclosure of that customer's saved cart contents. "
        "NOT MEASURED (stated so it is not read as proven): the write-back path "
        "handleCartUpdated() -> trackPartiallySubmittedCart() early-returns unless mailchimp_is_configured(), "
        "which needs a real Mailchimp API key; I did not fake credentials, so the 'overwrite the victim's "
        "saved cart' half is a code reading only. Note the lab cookie carried the Secure flag over plain "
        "HTTP, so curl's cookie JAR stayed empty at first - the header had to be read with curl -D. Judging "
        "by the empty jar alone would have produced a false 'not exploitable' (protocol rule 0-b)."
    ),
    "escalation_attempted": (
        "S I-1/I-2 pass. (1) Re-read the same function to the end: besides the cart restore it also cookies "
        "mailchimp_user_previous_email, and getCurrentUserEmail() trusts that cookie for every later "
        "attribution decision - that is the hinge for the unmeasured write path above. (2) Followed the "
        "primitive to read points: the restored cart lands in the visitor's WooCommerce session, which is "
        "why the mini-cart fragment endpoint reveals it; no other endpoint echoes the row. (3) Checked the "
        "unserialize() at service.php:893/897 as a possible PHP Object Injection: the 'cart' column is "
        "written only by trackPartiallySubmittedCart() as maybe_serialize(WC()->cart->get_cart()), i.e. "
        "server-derived, so there is no attacker-controlled byte stream reaching unserialize() - REJECTED, "
        "and deliberately not claimed. (4) Score: C:L is measured; I is left at N because the overwrite path "
        "was not reproduced."
    ),
}
print("dynamic:", kb.apply_dynamic(entry_id, dyn))

import json  # noqa: E402
p = kb.FINDINGS_DIR / f"{entry_id}.json"
rec = json.loads(p.read_text(encoding="utf-8"))
rec["cvss"] = (
    "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N = 5.3 (claimed: measured unauthenticated disclosure of a named "
    "customer's saved cart plus an e-mail-existence oracle, requiring only knowledge of the address) "
    "| up to C:L/I:L = 6.5 if the code-level write-back path (cookie-driven attribution -> UPDATE the row "
    "keyed by md5(e-mail)) is demonstrated on a Mailchimp-connected store - NOT claimed, not measured"
)
p.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
print("cvss written")
