#!/usr/bin/env python3
"""Close the 48 engine-raised candidate rows the mVDP deep-read (engine1) reviewed and cleared.
Reasons are transcribed from the per-plugin subagent read_summaries (2026-08-21)."""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from rt import kb

POI = ("POI FP (engine1 read): maybe_unserialize runs on _wl_* options/meta the plugin itself wrote; "
       "no attacker primitive places a raw serialized-object string into those keys.")

FPS = [
  # dark-reader: 8 axis-XSS in the admin settings template
  ("dark-reader", "admin/templates/tabs-content.php", l,
   "XSS FP (engine1 read): emits hardcoded ternary strings ('enabled'/'disabled'/'display:none'/'') or fixed "
   "style output, never the raw option value; real values printed via esc_attr/esc_html/checked/selected; all "
   "admin-only (manage_options) and no superglobal echoed.")
  for l in (1188, 1237, 1248, 1255, 1262, 1340, 1352, 1364)
] + [
  # login-with-cognito: 8 SSRF (host hardcoded)
  ("login-with-cognito", "class-mocognito-customer.php", l,
   "SSRF FP (engine1 read): request URL is get_option('host_name').'/moas/...'; host_name is only ever written "
   "as the hardcoded literal 'https://login.xecurify.com', never from $_GET/$_POST/$_REQUEST. Not attacker-controllable.")
  for l in (83, 124, 181, 313, 344, 405, 442, 646)
] + [
  # login-with-cognito: 2 authbypass in the OAuth callback login path
  ("login-with-cognito", "class-mocognito-widget.php", l,
   "auth-bypass FP for a request-forgeable unauth flaw (engine1 read): the OAuth callback login is protected by a "
   "correctly-implemented HMAC state parameter (wp_salt('auth'), 5-min window, cookie/IP binding) that cannot be "
   "forged without the server secret. The only residual weakness is an on-path/MITM id_token forgery "
   "(sslverify=false + no JWT signature validation, JWKS premium-gated), reported separately as low/MITM-precondition.")
  for l in (519, 520)
] + [
  # login-with-cognito: admin settings save (nonce + admin cap)
  ("login-with-cognito", "mo_oauth_settings.php", l,
   "auth-bypass/options-write FP (engine1 read): each path is wrapped in wp_verify_nonce(<specific action>) AND "
   "current_user_can('administrator'); option names are hardcoded literals, values sanitized.")
  for l in (177, 178, 227, 338, 339, 340, 341)
] + [
  # wordlift POI axis rows (self-written data)
  ("wordlift", "classes/dataset/background/class-sync-background-process-started-state.php", 117, POI),
  ("wordlift", "classes/dataset/background/class-sync-background-process-started-state.php", 124, POI),
  ("wordlift", "classes/task/background/class-background-task-started-state.php", 71, POI),
  ("wordlift", "classes/task/class-all-posts-task.php", 50, POI),
  ("wordlift", "classes/vocabulary/data/term-count/class-cached-term-count.php", 34, POI),
  ("wordlift", "includes/class-wordlift-entity-service.php", 487, POI),
  ("wordlift", "includes/class-wordlift-key-validation-service.php", 191, POI),
  ("wordlift", "includes/class-wordlift-key-validation-service.php", 193, POI),
  # wordlift other FPs
  ("wordlift", "classes/features/class-response-adapter.php", 105,
   "options-write FP (engine1 read): init_from_env() reads $_ENV, not HTTP input; no request-controlled option write."),
  ("wordlift", "includes/class-wordlift-deactivator-feedback.php", 142,
   "SSRF FP (engine1 read): URL is the hardcoded get_deactivation_feedback_url(), and the handler is nonce-gated."),
  ("wordlift", "includes/schemaorg/class-wordlift-schemaorg-sync-service.php", 88,
   "missing-authz FP (engine1 read): wl_sync_schemaorg load($contents) is a private method WP calls with no args, "
   "so $contents=null and json_decode bails — effective no-op."),
  ("wordlift", "modules/super-resolution/includes/Super_Resolution_Controller.php", 66,
   "LFI/file FP (engine1 read): REST routes use permission_callback current_user_can('edit_post',$attachment_id); "
   "path comes from get_attached_file($id), not attacker input."),
  ("wordlift", "modules/super-resolution/includes/Super_Resolution_Controller.php", 79,
   "XSS/file FP (engine1 read): same edit_post-gated attachment path; no attacker-controlled input to the sink."),
  ("wordlift", "modules/super-resolution/includes/Super_Resolution_Controller.php", 93,
   "file-delete FP (engine1 read): edit_post($attachment_id)-gated; target is get_attached_file($id), not attacker path."),
  ("wordlift", "modules/super-resolution/includes/Super_Resolution_Controller.php", 213,
   "file-delete/dataflow FP (engine1 read): edit_post($attachment_id)-gated; path from get_attached_file($id)."),
  # where-did-they-go-from-here
  ("where-did-they-go-from-here", "includes/admin/class-tools-page.php", 247,
   "LFI FP (engine1 read): reads $_FILES['import_settings_file']['tmp_name'] (server-generated upload path, not "
   "attacker text) behind current_user_can('manage_options') + wp_verify_nonce + a 'json' extension check."),
  ("where-did-they-go-from-here", "includes/admin/settings/class-metabox-api.php", 198,
   "RCE FP (engine1 read): call_user_func target is method_exists-resolved 'sanitize_{$type}_field' where $type is "
   "developer-defined (registered_settings), not user input; only the callback ARG is user-controlled; gated by "
   "wp_verify_nonce + current_user_can('edit_post')."),
  ("where-did-they-go-from-here", "includes/class-top-tracked.php", 65,
   "deserialize/POI FP (engine1 read): the meta key holds only an int array (absint on write); get_post_meta returns "
   "the already-unserialized array and maybe_unserialize no-ops on a non-string. No path to store a serialized-object string."),
  ("where-did-they-go-from-here", "includes/class-tracker.php", 32,
   "BAC by-design (engine1 read): the nopriv tracker is the plugin's core feature; it writes a sanitized absint-ID "
   "array to a single FIXED meta key on a URL-resolved post. No attacker-controlled meta key, no sensitive sink, "
   "integer value. Not submittable even under mVDP-expanded scope."),
  # solr-power (the real bug is the facet-key injection at line 540, confirmed separately)
  ("solr-power", "includes/class-solrpower-options.php", 106,
   "options-write FP (engine1 read): action_wpmuadminedit update_site_option is gated by check_admin_referer and "
   "writes only allowlisted core-registered option names (allowed_options filter) — not arbitrary option write."),
  ("solr-power", "includes/class-solrpower.php", 53,
   "BAC FP (engine1 read): wp_ajax_nopriv_solr_search is a legitimate public search over WP_Query returning published "
   "posts; not a BAC on private data by itself. The real defect is the unauth facet-key Solr injection at "
   "class-solrpower-wp-query.php:540 (confirmed separately)."),
  ("solr-power", "solr-options-page.php", 33,
   "XSS FP (engine1 read): output is esc_attr/esc_html wrapped or a literal 'nav-tab-active' based on isset(); the "
   "options page requires manage_options."),
]

# The one row that is a CORRECT detection of confirmed Finding A (do not file as FP):
DUPES = [
  ("wordlift", "includes/class-wordlift-key-validation-service.php", 149, "bf8ce05e52cf0757", "e5e59387bfdf7314",
   "engine7 axes/nonce row at the same line as the dynamically-confirmed wl_validate_key missing-authz finding — "
   "correct detection of the same defect, not a separate vulnerability."),
]

ok = fail = 0
for tgt, f, l, reason in FPS:
    r = kb.mark_manual_fp(tgt, f, int(l), reason)
    if r in ("added", "updated", "moved", "recorded") or "fp" in str(r).lower() or r == "ok":
        ok += 1
    else:
        print(f"  [{r}] {tgt} {f}:{l}")
        if r not in ("added", "updated"):
            fail += 1
print(f"mark_manual_fp: {ok} closed, {len(FPS)-ok} not-ok")

for tgt, f, l, cand_id, conf_id, reason in DUPES:
    try:
        r = kb.mark_duplicate_of(cand_id, conf_id, reason)
        print(f"  dup {tgt} {f}:{l} -> {r}")
    except Exception as e:
        print(f"  dup ERROR {tgt} {f}:{l}: {e}")
print("done.")
