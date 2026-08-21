#!/usr/bin/env python3
"""Record the round-2 mVDP findings (2026-08-22, seed 260822) into the KB.
3 dynamically confirmed (evergreen, paid-membership) + 2 source-confirmed (wp-mailster, terms-popup)."""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from rt.verifier import VerifiedFinding
from rt import kb, cvecheck

REPRO = {"wordpress": "7.0.1 (lab)", "php": "8.3.32 (lab)", "docker_image": "wordpress (rt_wordpress_wp)", "os": "linux/docker"}
records = []

# ---- 1) evergreen-content-poster: unauth run() dispatcher (disconnect_buffer wipe + disconnect_twitter write) [DYNAMIC]
EV = VerifiedFinding(
    plugin="evergreen-content-poster", version="1.4.8",
    file="includes/class-evergreen_content_poster.php", line=414,
    vuln_class="broken_access_control",
    sink="run() inline dispatcher (fires on EVERY request, no auth) -> disconnect_buffer: Buffer::deauthorize() delete_option('ecp_buffer_profiles')+update_option('ecp_buffer_pre_profile'); disconnect_twitter: update_option('buffer-already-connected','false')",
    code="run_evergreen_content_poster() called at file scope (evergreen_content_poster.php:556) -> run() checks $_REQUEST['action']=='disconnect_buffer'/'disconnect_twitter' with NO nonce/current_user_can/is_user_logged_in; carries a phpcs:ignore NonceVerification.Recommended 'read-only action routing' comment but the action WRITES/DELETES options",
    engines=["engine1", "engine1-verify", "engine3"],
    agreement="finder+adversarial-verifier+dynamic",
    guards=["none on the run() dispatcher (remove_token/remove_profiles are manage_options-gated but delete_option('ecp_buffer_profiles'), update_option('ecp_buffer_pre_profile') and update_option('buffer-already-connected') run unconditionally)"],
    verdict="confirmed", confidence="high",
    rationale=("Any unauthenticated visitor (or CSRF) requesting ?action=disconnect_buffer wipes the site's connected Buffer "
               "social-profile config (delete_option) and overwrites ecp_buffer_pre_profile; ?action=disconnect_twitter flips "
               "buffer-already-connected to 'false'. Breaks scheduled/evergreen posting until an admin reconnects. "
               "DYNAMICALLY CONFIRMED: unauth GET (no cookies) wiped seeded ecp_buffer_profiles (SENTINEL-PROFILES-123 -> empty) "
               "and flipped buffer-already-connected true->false."),
    severity_hint="medium",
    diff="+ in run(): if(!current_user_can('manage_options') || !check_admin_referer('ecp_action')) return; before the action dispatch",
    verification=[{"method": "dynamic+escalation+chain", "result": "confirmed",
                   "detail": "unauth GET /?action=disconnect_buffer -> ecp_buffer_profiles deleted, ecp_buffer_pre_profile='[]'; unauth GET /?action=disconnect_twitter -> buffer-already-connected='false'. HTTP 302 (post-action redirect); judged by persisted option state, credentials omitted."}],
    dynamic={"verdict": "confirmed", "privilege": "unauthenticated",
             "steps": "seed ecp_buffer_profiles=SENTINEL + buffer-already-connected=true -> unauth curl ?action=disconnect_buffer & ?action=disconnect_twitter -> options wiped/flipped",
             "escalation_attempted": ("Chained toward token theft / arbitrary write: NOT reached -- remove_token()/remove_profiles() are "
                                      "manage_options-gated so the OAuth token is not deleted for unauth, and the writes are fixed key/value "
                                      "(delete ecp_buffer_profiles, set buffer-already-connected='false'); no arbitrary-key/value write, no privesc. "
                                      "Strongest impact is repeatable unauth data-destruction of the integration config + state desync (DoS of posting).")},
    source="unauthenticated ?action=disconnect_buffer / disconnect_twitter (run() dispatcher)",
)
records.append((EV, dict(installs=100, cvss=6.5, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L",
                         cwe="CWE-862", venue="Patchstack (mVDP) + WPScan", precondition="none (unauthenticated; runs on every request)"),
                dict(verdict="probably_new", cve="", depth="source",
                     evidence=("Adjacent to CVE-2024-12071 (evergreen missing capability check on delete_network_post(), unauth arbitrary post "
                               "deletion, <=1.4.4). Diffed 1.4.4 vs 1.4.5: the CVE fix only COMMENTED OUT the wp_ajax_nopriv_delete_network_post* "
                               "registrations (lines 345/356); it never touched the run() inline dispatcher -- the disconnect_buffer (L396) and "
                               "disconnect_twitter (L403) branches are byte-identical across 1.4.4/1.4.5 and remain unguarded on latest 1.4.8 "
                               "(dynamically exploited). Distinct unauthenticated code path, unnamed in advisories -> probably_new. Human confirms."))))

# ---- 2) paid-membership: subscriber negative-amount donation mints wallet balance + debits any user [DYNAMIC]
PM = VerifiedFinding(
    plugin="paid-membership", version="3.2.9",
    file="inc/shortcodes.php", line=3122,
    vuln_class="payment_order_manipulation",
    sink="transaction('micropayments_donation',$clientID,-$amount) self-credit + transaction('micropayments_donation_receive',$userID,$amount*ratio) victim-debit -> micropayments_transaction() update_user_meta(...,'micropayments_balance', current+amount) with NO floor",
    code="$amount=(float)$_POST['amount'];  // NO abs()/positivity check. Guards: !$amount (negative is truthy -> passes), $current_user->ID==clientID, nonce vw_donation_<clientID>_<userID>, role in rolesDonate (subscriber default), balance($clientID)<$amount (0<-100 == false -> passes)",
    engines=["engine1", "engine1-verify", "engine3"],
    agreement="finder+adversarial-verifier+dynamic",
    guards=["insufficient: nonce + role + is_user_logged_in present, but the magnitude guard balance<amount is bypassed by a negative sign; no abs()/min-clamp on amount"],
    verdict="confirmed", confidence="high",
    rationale=("A logged-in subscriber POSTing action=vwpm_donate with amount=-100 (clientID=self, userID=victim) mints |amount| of "
               "micropayments_balance for themselves (money creation) and debits an arbitrary victim's balance by |amount|*ratio. "
               "DYNAMICALLY CONFIRMED: subscriber (uid 146) amount=-100 -> own balance 0->100.00, victim (uid 147) 500->400.00. "
               "The minted balance is spendable across the whole MicroPayments economy (paid content/subscriptions/downloads)."),
    severity_hint="high",
    diff="+ $amount = abs((float)$_POST['amount']);  if ($amount <= 0) { echo 'Invalid amount'; exit; }",
    verification=[{"method": "dynamic+escalation+chain", "result": "confirmed",
                   "detail": "subscriber cookie + session-bound nonce vw_donation_146_147; POST amount=-100 -> 'Donation completed: -100'; user_meta micropayments_balance: attacker 0->100.00, victim 500->400.00."}],
    dynamic={"verdict": "confirmed", "privilege": "subscriber",
             "steps": "create subscriber(attacker 146)+victim(147), seed balances 0/500 -> gen attacker cookie + nonce (session-token bound) -> POST vwpm_donate amount=-100 -> balances 100/400",
             "escalation_attempted": ("Chained the minted balance to real monetary impact: the self-credited micropayments_balance is spendable "
                                      "across the MicroPayments economy (buy paid content/subscriptions/downloads for free, tip, withdraw) and the "
                                      "flaw simultaneously drains any targeted user's wallet into the negative. Repeatable for unbounded inflation. "
                                      "No further primitive needed; this is direct financial integrity loss at subscriber privilege.")},
    source="$_POST['amount'] negative (admin-ajax vwpm_donate, subscriber)",
)
records.append((PM, dict(installs=10, cvss=7.1, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:L",
                         cwe="CWE-20 (Improper Input Validation) / CWE-840 (Business Logic Errors)", venue="Patchstack (mVDP) + WPScan",
                         precondition="donate role includes subscriber (rolesDonate default) and a [videowhisper_donate] page exists to mint the nonce (default)"),
                dict(verdict="probably_new", cve="", depth="source",
                     evidence=("Known videowhisper/MicroPayments advisories: CSRF <=1.9.6 and Reflected XSS <=3.1.6 -- different vectors. No "
                               "advisory names a negative-amount donation / wallet-balance manipulation. Confirmed on latest 3.2.9 that vwpm_donate "
                               "(inc/shortcodes.php:3122) has no abs()/positivity check and the balance<amount guard is sign-bypassable. probably_new; human confirms."))))

# ---- 3) wp-mailster: unauth unsubscribe not bound to recipient (nopriv AJAX + link-based indeed2) [SOURCE-CONFIRMED]
WM = VerifiedFinding(
    plugin="wp-mailster", version="1.8.23.0",
    file="wp-mailster.php", line=1522,
    vuln_class="idor",
    sink="MstSubscribeUtils::unsubscribeUser($email,$listId) -> DELETE FROM {prefix}mailster_list_members / mailster_group_users",
    code="wp_ajax_nopriv_wpmst_unsubscribe_plugin: guards are check_ajax_referer('wpmst_unsubscribe_plugin_nonce') [minted in the PUBLIC unsubscribe form; anon nonces are shared] + get_transient('wpmst_subscribe_forms_'.$formId) [set when the public form renders]; email/listId from $_REQUEST; only check on target is isRecipient($listId,$email) (list membership) -- NO per-recipient secret/ownership. Same root cause in the link-based confirm_unsubscribe=indeed2 path (wp-mailster.php:2199): email re-read from $_REQUEST unbound to the mail-level hash (checkUnsubscribeKeyOfMail uses the mail's single shared hashkey).",
    engines=["engine1", "engine1-verify"],
    agreement="finder+adversarial-verifier (source-confirmed; not dynamically reproduced)",
    guards=["present-but-bypassable: public nonce + public transient are both obtainable by any unauth visitor; the only target check (isRecipient) proves list membership, not requester ownership of the email"],
    verdict="confirmed", confidence="high",
    rationale=("An unauthenticated attacker loads the public [mst_unsubscribe] form (mints the anon nonce + sets the transient), then POSTs "
               "action=wpmst_unsubscribe_plugin with subscriber_email=<victim> to DELETE any known subscriber from any list. The unsubscribe "
               "action is not bound to a per-recipient secret. The link-based indeed2 path is the same defect (hash is per-mail, not per-recipient; "
               "email swappable). Enables targeted/mass unsubscribe = denial of newsletter delivery + subscriber-list manipulation. "
               "SOURCE-CONFIRMED by finder + adversarial verifier (exact unguarded DELETE path traced); NOT dynamically reproduced (wp-mailster "
               "defers table creation to a setup wizard - reproduction needs the full list/subscriber/form setup)."),
    severity_hint="medium",
    diff="+ bind unsubscribe to a per-recipient secret: require sha1(recipient_id . recipient_hashkey) matching the target email, not just list membership",
    verification=[{"method": "source-trace+escalation+chain", "result": "confirmed-source",
                   "detail": "Two independent source reviews (finder + adversarial verifier) traced entry(nopriv/indeed2) -> $_REQUEST email -> isRecipient-only check -> unsubscribeUser DELETE, confirming no per-recipient ownership guard. Dynamic reproduction pending (setup-wizard gated)."}],
    dynamic={"verdict": "source_confirmed", "privilege": "unauthenticated",
             "steps": "NOT dynamically reproduced -- wp-mailster does not auto-create its tables on activation (setup-wizard gated). Reviewer test plan: create list (allow_unsubscribe=1, single opt-out) + victim subscriber + [mst_unsubscribe] page, scrape nonce+formIdentifier, unauth POST with victim email, verify victim row DELETEd.",
             "escalation_attempted": ("Chained toward mass impact: enumerate/guess subscriber emails to unsubscribe an entire list (denial of newsletter "
                                      "delivery) and drop victims from groups (removeFromGroup). No privilege gain, no data disclosure; the impact is "
                                      "integrity/availability of the subscriber lists. Precondition list allow_unsubscribe=1 + single opt-out is the "
                                      "common/default config for a public unsubscribe form.")},
    source="$_REQUEST subscriber_email (nopriv wpmst_unsubscribe_plugin + confirm_unsubscribe=indeed2)",
)
records.append((WM, dict(installs=300, cvss=6.5, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L",
                         cwe="CWE-639 (Authorization Bypass Through User-Controlled Key)", venue="Patchstack (mVDP) + WPScan",
                         precondition="target list has allow_unsubscribe=1 AND single opt-out (not double-opt-in) -- the common/default public-unsubscribe config"),
                dict(verdict="probably_new", cve="", depth="source",
                     evidence=("Known wp-mailster advisories: Sensitive Data Exposure <=1.8.17.0 and Reflected/Stored XSS <=1.8.16/17.0 -- none is the "
                               "unsubscribe IDOR. On latest 1.8.23.0 the unsubscribe path has no per-recipient binding (source-confirmed). probably_new; human confirms."))))

# ---- 4) terms-popup-on-user-login: subscriber-controlled stored XSS into admin user-edit page [SOURCE-CONFIRMED]
TP = VerifiedFinding(
    plugin="terms-popup-on-user-login", version="2.1.2",
    file="admin/class-terms-popup-on-user-login-user-edit-page.php", line=129,
    vuln_class="stored_xss",
    sink="echo $user_accepted_token inside value=\"...\" (no esc_attr) on the admin edit_user_profile screen",
    code="REST /accept-terms (permission_callback = wp_rest nonce only, any subscriber) stores tpul_visitor_id via sanitize_text_field (strips <> but PRESERVES double-quotes); admin opening the user's profile renders value=\"<?php echo $user_accepted_token; ?>\" -> attribute-breakout payload (e.g. \" autofocus onfocus=... x=\") executes in admin context",
    engines=["engine1", "engine1-verify"],
    agreement="finder+adversarial-verifier (source-confirmed; not dynamically reproduced)",
    guards=["absent at output (no esc_attr); input sanitize_text_field does not encode quotes; REST permission_callback is wp_rest nonce only (no current_user_can)"],
    verdict="confirmed", confidence="high",
    rationale=("A subscriber POSTs tpul_visitor_id containing an attribute-breakout XSS payload (no angle brackets, survives sanitize_text_field) "
               "to REST /accept-terms; when an admin later opens that user's profile edit screen, the payload executes in admin context -> cookie/nonce "
               "theft, create-admin, full site takeover. SOURCE-CONFIRMED by finder + adversarial verifier (full store->sink chain traced). NOT "
               "dynamically reproduced (the vulnerable <input> only renders when the premium license is_active; faking premium license state deferred)."),
    severity_hint="high",
    diff="+ echo esc_attr($user_accepted_token);  // escape at output (and validate the token format on input)",
    verification=[{"method": "source-trace+escalation+chain", "result": "confirmed-source",
                   "detail": "finder + adversarial verifier traced REST store (sanitize_text_field preserves quotes) -> stored user_visitor_id -> raw echo in value=\"\" on edit_user_profile. Dynamic reproduction pending (premium-license-gated render)."}],
    dynamic={"verdict": "source_confirmed", "privilege": "subscriber",
             "steps": "NOT dynamically reproduced -- the token <input> at line 129 renders only if($this->license_is_active) (premium). Reviewer test plan: activate premium license, subscriber POSTs /accept-terms with quote-breakout tpul_visitor_id, admin opens the user's profile -> JS fires.",
             "escalation_attempted": ("Chained: admin-context stored XSS -> use the admin session to create a new administrator / plant a persistent "
                                      "backdoor via wp-admin AJAX = full site takeover from a subscriber account. Precondition: premium license active "
                                      "(the vulnerable field is gated behind if(license_is_active)).")},
    source="tpul_visitor_id (REST /accept-terms, subscriber)",
)
records.append((TP, dict(installs=700, cvss=6.5, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", cwe="CWE-79",
                         venue="Patchstack (mVDP) + Wordfence + WPScan",
                         precondition="premium license active (the token <input> renders only inside if(license_is_active)); admin must view the attacker's profile"),
                dict(verdict="probably_new", cve="", depth="source",
                     evidence=("No CVE found for terms-popup-on-user-login (search returned unrelated popup plugins). On latest 2.1.2 the /accept-terms "
                               "REST store + unescaped admin-side echo is present (source-confirmed). probably_new; human confirms."))))

for vf, ctx, dd in records:
    fp = vf.fingerprint()
    action = kb.record(vf, context={**REPRO, **ctx})
    r = cvecheck.record(fp, verdict=dd["verdict"], evidence=dd["evidence"], cve=dd.get("cve", ""), depth=dd["depth"])
    print(f"[{vf.plugin}] {vf.file}:{vf.line}  id={fp}  kb={action}  cve-dd={r} ({dd['verdict']})")
print("done.")
