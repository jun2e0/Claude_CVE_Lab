import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from rt import kb
from rt.verifier import VerifiedFinding

vf = VerifiedFinding(
    plugin="elegro-payment", version="1.0.0",
    file="elegro-payment.php", line=206,
    vuln_class="auth_bypass",
    sink="secret compared with != not hash_equals",
    code="if ($private_api_key_client !== $requestHeaders[AUTHHEADER]) { wp_die('Access denied!'); }",
    engines=["engine7", "engine1", "engine3"], agreement=3,
    guards=["cap:NONE", "nonce:NONE", "auth:api-key-header-only"],
    verdict="confirmed", confidence=0.97,
    severity_hint="high",
    rationale=(
        "Unauthenticated payment-IPN authentication bypass. The WooCommerce gateway registers "
        "woocommerce_api_wc_elegro_payment (public, /?wc-api=wc_elegro_payment) from its constructor, "
        "so the endpoint exists whenever the plugin is active - WooCommerce instantiates every "
        "registered gateway regardless of enabled state. The only gate compares the stored Secret "
        "API Key against an attacker-supplied header with !==. That option's declared default is '' "
        "(init_form_fields, line 105-110), so on any install where the key was never entered an "
        "EMPTY Elegro-Authorization header satisfies the comparison. isset() does not reject an "
        "empty string, so the preceding presence check passes too. "
        "CONFIRMED DYNAMICALLY in the local Docker lab, unauthenticated and cookie-less: "
        "no header -> 'Access denied!'; wrong key -> 'Access denied!'; EMPTY header -> {'status':'success'} "
        "and order 557 persisted pending -> processing. "
        "NEGATIVE CONTROL: with private_api_key set to a real value the empty header is denied and "
        "the real key still works, so the precondition is exactly 'Secret API Key unset' (the default "
        "state after activation, not a misconfiguration the admin has to create)."
    ),
    diff="",
)

ctx = {
    "installs": 20000,
    "cvss": "8.2",
    "cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N",
    "cwe": "CWE-287 Improper Authentication (insecure default: empty shared secret)",
    "venue": "WPScan (Patchstack OUT: payment bypass is mVDP-only; Wordfence OUT: 20,000 < 50,000 and business-logic flaws are explicitly out of scope)",
    "precondition": "plugin active + WooCommerce active + gateway Secret API Key never entered (declared default '')",
    "dynamic": {
        "confirmed": True,
        "escalation_attempted": True,
        "escalation_result": (
            "CHAINING (protocol I). Traced the primitive to every reachable end state, all confirmed "
            "in the lab on separate orders:\n"
            "  (a) NO knowledge required -> any order id can be forced to 'failed'. The amount branch "
            "      is an else, not a rejection: a wrong amount still calls update_status('failed'). "
            "      Order 558 (total 77.77, sent amount 1.0) -> failed. Iterating ids destroys the "
            "      shop's whole order book without knowing a single total.\n"
            "  (b) status != 'success' -> 'cancelled'. Order 559 -> cancelled.\n"
            "  (c) exact total -> 'processing' (= paid). Order 557 -> processing, and the merchant's "
            "      'New order' email fired, so the shop is actively told to fulfil it.\n"
            "  (d) The 'must know the total' limit in (c) DISSOLVES because the attacker can choose the "
            "      order: they place a normal checkout for any item, read their own total off the "
            "      screen, then mark it paid. No guessing. This is the practical exploit and it is why "
            "      the finding is payment bypass, not merely order-status tampering.\n"
            "  (e) Response oracle: 'success' vs 'insufficient_funds' distinguishes a correct total, so "
            "      order totals are recoverable - but each probe sets the order to 'failed', so the "
            "      read is destructive. Scored C:L for this, not C:H.\n"
            "  NOT reachable, checked and negative: no write to options/users/files, no path or object "
            "  injection - the handler only calls WC_Order::update_status and add_order_note. No "
            "  privilege gain. Escalation to RCE was looked for and is NOT present."
        ),
    },
    "verification": [
        {"method": "engine3 dynamic + escalation/chain",
         "note": "baseline(no header)=denied; wrong key=denied; EMPTY header=success; "
                 "557 pending->processing, 558->failed (amount unknown), 559->cancelled; "
                 "negative control with key configured = denied"},
    ],
    # NOTE: cve_due_diligence is deliberately NOT set here. That field is owned by
    # scripts/cve_check.py, which writes it in a specific shape (verdict/depth/evidence/
    # checked_at/sources/candidates) and refuses to overwrite a settled conclusion. Writing
    # a hand-rolled dict with a 'conclusion' key made cve_check read verdict=None, treat it
    # as settled, and refuse to record the real result. Run instead:
    #     python scripts/cve_check.py --quick 76374180c7fc13d6
}

res = kb.promote(vf, ctx)
print("promote ->", res)
