#!/usr/bin/env python3
"""Round 2026-07-30 #3 manual-FP marking. Two findings CONFIRMED dynamically and kept:
  - still-be-combine-social-photos SSRF (07610959d8cb7093)  [not in this list]
  - review-manager api-call unauth Missing Auth (297c8f3257bd88c1, review-manager.php:182)
    -> SKIP line 182 here (it is Confirmed; CVE due-diligence = duplicate of CVE-2025-31836).
Everything else reviewed by Claude (engine1) and determined FP / non-exploitable."""
import sys, re
sys.path.insert(0, "scripts")
from rt import kb

REASONS = {
    "push-notifications-for-web": "engine1 manual + engine3 dynamic: notification_token SQLi is a FALSE POSITIVE — WordPress wp_magic_quotes() addslashes()es $_POST and the code uses sanitize_text_field() WITHOUT wp_unslash(), so the single quote stays escaped (\\') inside the single-quoted SQL string. Dynamically verified: SLEEP() time-based, UNION, and bare-quote probes ALL failed to inject (server returned generated ids, stored values were literal). notification_token unauth path only inserts a token row (low BAC). LFI/upload/SSRF candidates are admin-context.",
    "passwords-manager": "engine1 manual: the categories ajax action is gated by current_user_can('manage_custom_data') (granted only to administrator) + wp_verify_nonce + is_admin; the LIMIT injection point uses FILTER_VALIDATE_INT on start/length. Not unauth, not injectable.",
    "easy-testimonial-rotator": "engine1 manual: etr_upload_photo is hardened (nonce 'etr_upload_photo' + IP & per-session rate limits + size cap + wp_check_filetype_and_ext content sniffing restricted to jpg/png/webp) -> no arbitrary upload; path_traversal (unlink/copy) is in the admin import/export path; save_testimonial is the nonce-guarded front-end submission form.",
    "projectify-lite": "engine1 manual: all 19 unserialize/maybe_unserialize sinks operate on trusted DB columns ($data->media/assignee/teams, $project->teams) that the plugin itself serialize()s on write (admin project-management CRUD) — not $_POST-sourced, so no object injection.",
    "joli-faq-seo": "engine1 manual: XSS candidates are admin settings-page echoes (admin-context).",
    "blogseo": "engine1 manual: wp_remote calls target fixed vendor AI/SEO API hosts; echoes are admin-context (one is capability-guarded).",
    "cf7-bitrix24-integration": "engine1 manual: cf7_bx24_webhook_handler is an intentionally-unauth external Bitrix24 webhook receiver; the flagged file_get_contents is php://input (reading the request body, NOT a file/SSRF read); the webhook row is stored via $wpdb->insert (parameterized). Missing signature verification is a design weakness (webhook spoofing) but low concrete impact / not the flagged sink class.",
    "moowoodle": "engine1 manual: the critical call_user_func is in vendor/composer/autoload_real.php (Composer autoloader) — vendor noise, not plugin code.",
    "analogwp-site-notes": "engine1 manual: agwp_sn_get/save_settings are authed-ajax gated by nonce (admin settings).",
    "image-hub": "engine1 manual: image_hub_update_settings is authed-ajax nonce-guarded admin settings.",
    "bayarcash-wc": "engine1 manual: single XSS candidate is admin/settings echo context.",
    "venomaps": "engine1 manual: vmap_set_csv is nonce-guarded authed; the unserialize sink is maybe_unserialize() of trusted plugin data; SSRF candidate is a fixed maps vendor endpoint.",
}
RM_418 = "engine1 manual + engine3: same unauthenticated review-manager handler family as the CONFIRMED finding at review-manager.php:182 (mryrm_api_request, fake RM_SSL presence-check). The whole plugin's unauth Missing-Authorization is a DUPLICATE of CVE-2025-31836; recorded/confirmed under id 297c8f3257bd88c1 (line 182). Not a separate novel finding."

count = 0
with open("scripts/_unread3_list.txt", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if not line: continue
        m = re.match(r"^(\S+)\s+(\S+):(\d+)\s+\[", line)
        if not m:
            print("SKIP:", line); continue
        slug, fpath, lineno = m.group(1), m.group(2), int(m.group(3))
        if slug == "review-manager" and fpath.endswith("review-manager.php") and lineno == 182:
            continue  # CONFIRMED — leave it
        if slug == "review-manager" and lineno == 418:
            reason = RM_418
        else:
            reason = REASONS.get(slug, "engine1 manual review: non-exploitable / false positive (see round narrative).")
        try:
            kb.mark_manual_fp(slug, fpath, lineno, reason); count += 1
        except Exception as e:
            print(f"ERR {slug} {fpath}:{lineno} -> {e}")
print(f"marked {count} candidates as manual FP")
