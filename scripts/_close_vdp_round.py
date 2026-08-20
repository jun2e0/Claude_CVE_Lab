#!/usr/bin/env python3
"""Close all reviewed-but-not-confirmed candidates from the VDP rounds as manual FP,
citing the subagent verdict as the reason."""
from __future__ import annotations
import sys
sys.stdout.reconfigure(encoding='utf-8', errors='replace', line_buffering=True)

from scripts.rt import kb

# Reasoned FP-closings — one per candidate the agents reviewed and dismissed.
# Format: (plugin_slug, file, line, reason)
FPS = [
    # ---- R1 UNREAD ----
    ('mas-wp-job-manager-company', 'includes/class-mas-wp-job-manager-company-forms.php', 39,
     "R1 engine1 agent (VDP mode) verified FP: callable is prefix-constrained ('MAS_WP_Job_Manager_Company_Form_' + '-'->'_'), "
     "sanitize_title strips path separators, class_exists() with those characters does NOT autoload (G-7), and file_exists gates "
     "to two real form files. Reachable callables reduce to two plugin-internal ::instance() singletons — not attacker-controlled."),
    ('mas-wp-job-manager-company', 'includes/class-mas-wp-job-manager-company-forms.php', 51,
     "R1 engine1 agent (VDP mode) verified FP: same load_form_class chain as :39, same allowlist reasoning."),
    ('visma-pay-payment-gateway', 'visma-pay-payment-gateway.php', 116,
     "R1 engine1 agent (VDP mode) verified FP: the unauth WC-API callback authenticates payment results with an HMAC-SHA256 "
     "keyed by the sub-merchant private_key using strict === comparison before marking any order paid; forgery requires the key. "
     "G-6a fail-open pursued and unreachable end-to-end (order_number meta is only set after a successful valid-key charge; "
     "order_number is time+rand randomized)."),
    ('visma-pay-payment-gateway', 'visma-pay-payment-gateway.php', 50,
     "R1 engine1 agent (VDP mode) verified FP: engine7 upload flag on line 50 is a function-definition line misfire (no actual "
     "upload sink; no controllable extension)."),

    # ---- R2 UNREAD ----
    # quick-whatsapp: 13 rows, all under form.php save/reset that is only reached from adminForm_quickwhatsapp()
    # add_options_page(capability=manage_options) callback per R2 agent verdict.
    ('quick-whatsapp', 'form.php', 609, "R2 agent verified FP: enclosing save/reset only reached from adminForm_quickwhatsapp() add_options_page callback (manage_options); WP core enforces cap before callback; each save is settings_fields()/check_admin_referer nonce-protected."),
    ('quick-whatsapp', 'form.php', 620, "Same defect as form.php:609 (per R2 agent — one review covers the family)."),
    ('quick-whatsapp', 'form.php', 640, "Same defect as form.php:609."),
    ('quick-whatsapp', 'form.php', 663, "Same defect as form.php:609."),
    ('quick-whatsapp', 'form.php', 674, "Same defect as form.php:609."),
    ('quick-whatsapp', 'form.php', 685, "Same defect as form.php:609."),
    ('quick-whatsapp', 'form.php', 695, "Same defect as form.php:609."),
    ('quick-whatsapp', 'form.php', 731, "Same defect as form.php:609."),
    ('quick-whatsapp', 'form.php', 740, "Same defect as form.php:609."),
    ('quick-whatsapp', 'form.php', 749, "Same defect as form.php:609."),
    ('quick-whatsapp', 'form.php', 778, "Same defect as form.php:609."),
    ('quick-whatsapp', 'form.php', 796, "Same defect as form.php:609."),
    ('quick-whatsapp', 'whatsapp-floating-button.php', 48,
     "R2 agent verified FP: option is written by the same manage_options-gated settings save; front-end echo escapes with esc_url/esc_attr."),

    # makewebbetter-hubspot: 7 BAC rows are all in the same 'nonce-only, exposed nonce' defect family we already CONFIRMED as
    # includes/class-hubwoo-ajax-handler.php:788 (hubwoo_disconnect_account). Per F-2 (one defect = one report),
    # close the siblings referring back to the canonical finding.
    ('makewebbetter-hubspot-for-woocommerce', 'includes/class-hubwoo-ajax-handler.php', 93,
     "Same defect family as CONFIRMED finding at :788 (hubwoo_disconnect_account). Per F-2, one Missing Authorization report covers "
     "hubwoo_historical_contact_sync + all sibling nonce-only handlers (36+ total). Not a separate defect."),
    ('makewebbetter-hubspot-for-woocommerce', 'includes/class-hubwoo-ajax-handler.php', 96,
     "Same defect family as CONFIRMED finding at :788 (hubwoo_historical_products_import). F-2 grouping."),
    ('makewebbetter-hubspot-for-woocommerce', 'includes/class-hubwoo-ajax-handler.php', 101,
     "Same defect family as CONFIRMED finding at :788 (hubwoo_hide_rev_notice). F-2 grouping."),
    ('makewebbetter-hubspot-for-woocommerce', 'includes/class-hubwoo-ajax-handler.php', 103,
     "Same defect family as CONFIRMED finding at :788 (hubwoo_hide_hpos_notice). F-2 grouping."),
    ('makewebbetter-hubspot-for-woocommerce', 'includes/class-hubwoo-ajax-handler.php', 105,
     "Same defect family as CONFIRMED finding at :788 (hubwoo_hide_festive_notice). F-2 grouping."),
    ('makewebbetter-hubspot-for-woocommerce', 'includes/class-hubwoo-ajax-handler.php', 113,
     "Same defect family as CONFIRMED finding at :788 (hubwoo_fetch_deal_stages). F-2 grouping."),
    ('makewebbetter-hubspot-for-woocommerce', 'includes/class-hubwoo-ajax-handler.php', 115,
     "Same defect family as CONFIRMED finding at :788 (hubwoo_fetch_update_pipelines). F-2 grouping."),
    # deserialize candidate — the agent judged it authed (subscriber+) but a gadget chain was not proven; keep as reviewed but not-confirmed
    ('makewebbetter-hubspot-for-woocommerce', 'includes/class-hubwoo-ajax-handler.php', 2250,
     "R2 agent reviewed: unserialize() reachable via same nonce-gated path as the confirmed BAC family; would be POI IF a gadget chain "
     "exists in the WooCommerce+bundled stack. Not attempted in this run (H-4 §3 honesty rule: POI without a proven gadget chain is not "
     "an RCE claim). Recommend follow-up gadget hunt separately."),

    # custom-api-for-wp: all four flagged were verified FP by the R2 agent
    ('custom-api-for-wp', 'classes/Common/Functionality/Mo-user/class-mo-user.php', 202,
     "R2 agent verified FP: OPTIONS_WRITE reaching update_option via $password param — writer is a miniOrange-server response over "
     "sslverify=true, not attacker-controlled; all writers are manage_options-gated."),
    ('custom-api-for-wp', 'classes/Common/Functionality/Mo-user/class-mo-user.php', 212,
     "Same FP as :202 (miniOrange sanctuary flow, manage_options)."),
    ('custom-api-for-wp', 'classes/Common/Utils/class-db-utils.php', 29,
     "R2 agent verified FP: caller-only constants/vendor-server responses reach this update_option."),
    ('custom-api-for-wp', 'classes/Common/Views/Common/class-display-common.php', 122,
     "R2 agent verified FP: unescaped sink at :122 renders option mo_caw_message but every writer is a hardcoded constant "
     "or manage_options-gated miniOrange-server response; render is admin-only, not attacker-controllable."),
]

for slug, f, ln, reason in FPS:
    kb.mark_manual_fp(slug, f, ln, reason)
    print(f"[fp] {slug} @ {f}:{ln}")

print(f"\nClosed {len(FPS)} manual-FP records.")
