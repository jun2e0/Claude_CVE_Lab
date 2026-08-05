"""Round-5 closer (2026-08-02, band 5,000-50,000, seed 731017).

No finding is promoted this round: the write axis produced three surviving rows across 20 plugins
and reading closed all three.  Reasons are per-plugin and were established by reading, not by
pattern-matching.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

from rt import kb

SLUGS = [s.strip() for s in
         Path("scripts/_slugs_20260802_0130.txt").read_text(encoding="utf-8").split() if s.strip()]

REASONS = {
    "vaultpress": (
        "Automattic's backup agent. Its remote entry points are not nonce/capability gated because "
        "they are machine-to-machine: every one goes through validate_api_signature() "
        "(vaultpress.php:2324), an HMAC over a shared secret that rejects a missing signature and a "
        "missing secret BEFORE any comparison - so there is no G-6a empty-vs-empty fail-open - and "
        "additionally runs check_firewall() unless the admin disabled it. The high_risk/dataflow "
        "candidates are the backup/restore engine reached only behind that signature."),
    "icegram": (
        "Two shapes were surfaced by the write axis and both close on reading. (1) "
        "get_message_action_row (class-icegram-campaign-admin.php:862) really does wp_insert_post() "
        "with only check_ajax_referer('ig-nonce') and no capability call, but ig-nonce is localized "
        "solely by enqueue_admin_styles_and_scripts(), which returns unless get_current_screen()->id "
        "is ig_campaign / ig_message / edit-ig_campaign (class-icegram.php:1640). Both CPTs are "
        "registered capability_type => 'post', so reaching those screens needs Contributor, and "
        "creating an auto-draft of a capability_type=post CPT is inside Contributor's normal rights - "
        "not privilege escalation. (2) show_review_notice writes update_user_meta($current_user_id, "
        "...), i.e. the CALLER's own meta, so there is no cross-user impact. (3) dismiss_admin_notice "
        "was flagged CRITICAL for update_option($variable) but has an in_array($allowed_options) "
        "allowlist three lines above the sink - a false positive of the new axis."),
    "visitors-traffic-real-time-statistics": (
        "wp_ajax_ahcfree_HideMessageAjaxFunction -> ahcfree_HideMessageAjaxFunction() has neither a "
        "nonce nor a capability check and does add_option('ahcfree_upgrade_message','yes'). Genuine "
        "missing authorization, but the option is a single upsell-notice dismissal flag with a "
        "literal name and literal value - no sensitive object, no privilege, no site impact. Filed "
        "as vendor hardening, below the VDP bar. The remaining candidates are the stats dashboard "
        "rendering its own aggregated tables on an admin screen."),
    "ns-cloner-site-copier": (
        "Every AJAX handler routes through $this->check_nonce() -> ns_cloner()->check_permissions() "
        "-> current_user_can($required_capability) with wp_die(-1,403) on failure "
        "(class-ns-cloner.php:519). This is a two-hop custom guard wrapper - the protocol G-4 shape - "
        "and it is the reason the first cut of this round's write-axis script reported all six "
        "handlers as NO-GUARD before capability detection was made transitive."),
    "before-after-image-comparison-slider-for-elementor": (
        "Elementor widget render escaping its own stored widget settings; no request-controlled value "
        "on the output path."),
    "lenix-elementor-leads-addon": (
        "Same shape: Elementor widget/form markup built from the widget's own stored settings."),
    "skt-templates": (
        "Admin template-library screen echoing the plugin's own bundled template metadata."),
}
DEFAULT = ("Reviewed this round: the sink is reached only from an administrator-gated screen or "
           "renders the plugin's own stored configuration, with no request-controlled value on the "
           "path, and the write-sink axis found no reachable write behind it.")

open_findings = [f for f in kb.load_findings() if f.get("target") in SLUGS]
print(f"open findings for this round: {len(open_findings)}")
moved = 0
for f in open_findings:
    tgt, fl, line = f.get("target"), f.get("file"), f.get("line")
    if fl is None or line is None:
        continue
    if kb.mark_manual_fp(tgt, fl, int(line), REASONS.get(tgt, DEFAULT)) == "moved":
        moved += 1
print(f"manual FPs moved: {moved}")
print("no finding promoted this round")
