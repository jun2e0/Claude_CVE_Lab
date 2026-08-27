#!/usr/bin/env python3
"""Record the 10 confirmed mVDP-round findings into the KB (seed 4986474, 2026-08-27)."""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
from rt import kb
from rt.verifier import VerifiedFinding

CTX = {"wordpress": "6.x", "php": "8.3.32", "os": "win32/docker (rt_wordpress_wp)",
       "docker_image": "wordpress:latest"}

def vf(**k):
    k.setdefault("code", ""); k.setdefault("engines", ["engine1-subagent", "engine3-dynamic"])
    k.setdefault("agreement", True); k.setdefault("guards", []); k.setdefault("verdict", "confirmed")
    k.setdefault("confidence", "high"); k.setdefault("diff", ""); k.setdefault("source", "")
    k.setdefault("rule_id", "manual-mvdp")
    return VerifiedFinding(**k)

F = []

# ---------------- creatorlms 1.2.16 ----------------
F.append(vf(plugin="creatorlms", version="1.2.16",
   file="includes/Importers/ScormImporter.php", line=751, vuln_class="lfi",
   sink="file_get_contents($this->temp_dir.'/'.$resource['href']) via REST import-scorm",
   severity_hint="critical",
   rationale="Contributor (edit_posts) path traversal -> arbitrary file READ. REST POST /creator-lms/v1/courses/import-scorm (permission=current_user_can('edit_posts')), no creator_lms_is_pro gate on import_scorm. imsmanifest.xml resource href is used unsanitized as temp_dir.'/'.href; process_scorm_html returns files with no <body> whole; stored as published crlms-lesson and read back via GET /lessons/{id}.",
   dynamic={"confirmed": True, "endpoint": "/creator-lms/v1/courses/import-scorm", "param": "imsmanifest href",
     "evidence": "As contributor id177: href=../../../wp-config.php -> lesson#788 content=6669B full wp-config.php (DB_PASSWORD/AUTH_KEY); href=../../../../../../etc/passwd -> lesson#789 root:x:0:0. Read-back GET /lessons/788 returns content with DB_PASSWORD.",
     "escalation_attempted": "CHAINED: wp-config.php disclosure yields DB creds + AUTH/SECRET salts -> salts allow forging valid auth cookies (wp_generate_auth_cookie) = contributor -> full admin session/site takeover; also arbitrary read of /etc/passwd and any server-readable file."}))

F.append(vf(plugin="creatorlms", version="1.2.16",
   file="includes/Importers/ScormImporter.php", line=2024, vuln_class="lfi",
   sink="copy($this->temp_dir.'/'.$file_path, uploads) after ltrim('./') bypass, via <img src> in SCORM html",
   severity_hint="high",
   rationale="Second traversal sink: import_media_file ltrim($path,'./') only strips leading dot/slash, so a non-leading traversal (d/../../../etc/passwd) survives and copy() writes the arbitrary server file into public wp-content/uploads, then wp_insert_attachment publishes it at a fetchable URL. Contributor via import-scorm.",
   dynamic={"confirmed": True, "endpoint": "/creator-lms/v1/courses/import-scorm", "param": "content.html <img src>",
     "evidence": "As contributor: content.html <img src='d/../../../../../../../../etc/passwd'> -> attachment#792 at wp-content/uploads/2026/08/passwd, file content = root:x:0:0 (PASSWD_CONTENT=YES), public URL http://localhost:8080/wp-content/uploads/2026/08/passwd.",
     "escalation_attempted": "CHAINED: arbitrary non-PHP file read via public uploads URL (complements the file_get_contents sink). A .php source landing in uploads may execute on some configs -> potential RCE; conservatively scoped as arbitrary file disclosure."}))

F.append(vf(plugin="creatorlms", version="1.2.16",
   file="includes/Rest/V1/UserController.php", line=62, vuln_class="bac",
   sink="WP_User_Query(number=-1) returns id/user_login/user_email/display_name for ALL users; permission=current_user_can('edit_posts')",
   severity_hint="medium",
   rationale="Contributor-level full user + email enumeration incl. administrators via GET /creator-lms/v1/users, far below WP core list_users (admin-only) bar.",
   dynamic={"confirmed": True, "endpoint": "/creator-lms/v1/users", "param": "-",
     "evidence": "As contributor id177: GET /creator-lms/v1/users -> 13 users incl admin email research@localhost.test and all logins/emails.",
     "escalation_attempted": "CHAINED: harvested admin username+email feeds targeted phishing / credential-stuffing against the admin account; no direct in-app privilege gain, so escalation bounded to reconnaissance."}))

F.append(vf(plugin="creatorlms", version="1.2.16",
   file="includes/Ajax.php", line=1077, vuln_class="idor",
   sink="openssl_decrypt(...,'aes-128-cbc','crlms-certificate-key',...) hardcoded key -> parse_str -> attacker student_id/course_id/certificate_id",
   severity_hint="high",
   rationale="Unauthenticated IDOR: wp_ajax_nopriv_creator_lms_download_certificate_from_email decrypts attacker blob forged with the source-hardcoded key; nonce is a uid-0 CSRF token freely obtainable on public course pages and does not bind IDs. Returns arbitrary user's name, course, completion date, certificate HTML.",
   dynamic={"confirmed": True, "endpoint": "admin-ajax.php?action=creator_lms_download_certificate_from_email", "param": "certificate_data",
     "evidence": "Unauth (uid=0) forged blob for victim IDs -> {success:true, student_name:'Victim RealName', course_name:'Secret Internal Course', date:'February 15, 2026'}. Negative control (wrong key) -> success:false.",
     "escalation_attempted": "CHAINED: attacker enumerates student_id/course_id ranges to dump every enrolled user's real name + completion dates + certificate HTML (mass cross-user PII disclosure); no privilege gain, bounded to data exposure."}))

# ---------------- bakkbone-florist-companion 7.8.4 ----------------
F.append(vf(plugin="bakkbone-florist-companion", version="7.8.4",
   file="src/core/ajax.php", line=936, vuln_class="bac",
   sink="petals_outbound_ajax() echoes <member>$mn</member><password>$pw</password> from bkf_petals_setting; wp_ajax_nopriv, no auth",
   severity_hint="high",
   rationale="Unauthenticated Petals Network API credential disclosure (member number + base64-decoded plaintext password). Registered wp_ajax_nopriv_petals_outbound when the Petals feature (bkf_features_setting['petals_on']) is enabled; no nonce/cap/credential check; all recordtype branches leak the stored creds. Also unauth WooCommerce order creation (recordtype 1) and comment injection (recordtype 3).",
   dynamic={"confirmed": True, "endpoint": "admin-ajax.php?action=petals_outbound", "param": "php://input XML",
     "evidence": "Unauth curl (no cookies), recordtype=99 + 2x crtyname/deltime -> HTTP200 <member>MEMBER-99887</member><password>PetalsPlaintextPW!secret</password>. Precondition: petals_on enabled (real florist feature toggle).",
     "escalation_attempted": "CHAINED: disclosed Petals member#+password let an attacker impersonate the florist on the external Petals exchange (third-party infra, not tested); within WP, recordtype=1 injects paid WooCommerce orders unauthenticated. Escalation to external-account takeover; local impact = bogus order/comment injection."}))

F.append(vf(plugin="bakkbone-florist-companion", version="7.8.4",
   file="src/core/ajax.php", line=1657, vuln_class="settings-change",
   sink="update_option('bkf_nonfloral_exclude_shipping', $_REQUEST['exclude']) with no cap/nonce",
   severity_hint="medium",
   rationale="Any authenticated user (subscriber) or CSRF-against-admin can write a store-wide shipping option (governs which FloristPress delivery methods/fees appear at checkout). Registered as authed wp_ajax_ with no current_user_can/nonce; sibling handlers all gate on manage_woocommerce+nonce.",
   dynamic={"confirmed": True, "endpoint": "admin-ajax.php?action=bkf_nonfloral_exclude_shipping", "param": "exclude",
     "evidence": "Subscriber auth cookie (id181) HTTP POST exclude=1 -> 'true'; option read-back = 1. Same request with NO cookie -> '0' (authed boundary).",
     "escalation_attempted": "NO further escalation: option name is a fixed literal (cannot reach default_role/etc.), value used only as a boolean -> bounded to store shipping-config tamper; no privesc/injection."}))

F.append(vf(plugin="bakkbone-florist-companion", version="7.8.4",
   file="src/core/ajax.php", line=1645, vuln_class="settings-change",
   sink="update_option('bkf_shipping_class_'.$_REQUEST['term_id'].'_nonfloral', bool) with no cap/nonce",
   severity_hint="medium",
   rationale="Any authenticated user can toggle any product_shipping_class non-floral flag (altering checkout delivery methods/fees) and create unbounded autoloaded junk options via attacker term_id. No cap/nonce; CSRF-able against admin.",
   dynamic={"confirmed": True, "endpoint": "admin-ajax.php?action=bkf_nonfloral", "param": "term_id,nonfloral",
     "evidence": "Subscriber cookie HTTP POST term_id=999&nonfloral=true -> 'true'; option bkf_shipping_class_999_nonfloral read-back = 1 (attacker-chosen term_id).",
     "escalation_attempted": "NO further escalation: option name bracketed by fixed prefix/suffix (no arbitrary-option overwrite), value boolean -> bounded to shipping-class flag tamper + autoloaded-option bloat (mild DoS)."}))

F.append(vf(plugin="bakkbone-florist-companion", version="7.8.4",
   file="src/core/ajax.php", line=1293, vuln_class="csrf",
   sink="phone_order(): wc_create_order/set_customer_id/payment_complete + wc_create_new_customer from $_REQUEST, cap-checked but NO nonce",
   severity_hint="medium", engines=["engine1-subagent"],
   rationale="Nonce-less privileged state-changing AJAX. current_user_can('manage_woocommerce') present but no wp_verify_nonce/check_ajax_referer anywhere in the ~200-line handler (verified in source; ~20 sibling handlers DO call wp_verify_nonce($_REQUEST['nonce'],'bkf')). A forged cross-site request in a logged-in shop_manager's session creates orders, marks them paid, and creates customer accounts with attacker billing meta.",
   dynamic={"confirmed": False, "endpoint": "admin-ajax.php?action=bkf_phone_order", "param": "-",
     "evidence": "Static-confirmed: 0 nonce/referer occurrences across the handler body (awk); sibling resend_invoice + ~20 handlers use wp_verify_nonce. CSRF defect is the missing token on a privileged endpoint.",
     "escalation_attempted": "CHAINED: victim shop_manager session -> forged paid orders + attacker-seeded customer accounts (billing_* meta). Requires victim interaction (CSRF); no unauth self-exploitation."}))

# ---------------- geo-mashup 1.13.21 (duplicate-risk) ----------------
F.append(vf(plugin="geo-mashup", version="1.13.21",
   file="geo-mashup.php", line=1173, vuln_class="stored-xss",
   sink="sprintf('<iframe name=\"%s\" ...', $map_data['name']) — shortcode 'name' attr echoed without esc_attr",
   severity_hint="medium",
   rationale="Contributor stored XSS via [geo_mashup_map name='x\" onload=...'] shortcode. Angle-bracket-free attribute breakout survives KSES (contributor lacks unfiltered_html) and the registered-shortcode wptexturize exemption; interactive_map_content() emits name into an iframe attr unescaped. Fires for front-end visitors and for editors/admins previewing the pending post (contributor->admin).",
   dynamic={"confirmed": True, "endpoint": "the_content shortcode render", "param": "name",
     "evidence": "As contributor id182: saved [geo_mashup_map load_empty_map=true name='x\" onload=\"alert(document.domain)'] survived KSES; render -> <iframe name=\"x\" onload=\"alert(document.domain)\" ...>.",
     "escalation_attempted": "CHAINED: payload fires in an editor/admin's authenticated session on preview -> JS can create an admin user / plant a backdoor (contributor->admin escalation)."}))

F.append(vf(plugin="geo-mashup", version="1.13.21",
   file="geo-mashup-ui-managers.php", line=259, vuln_class="idor",
   sink="GeoMashupDB::set_object_location/delete_object_location(object_name, attacker object_id) — nonce-checked, no ownership check",
   severity_hint="low", engines=["engine1-subagent"],
   rationale="Login-gated (type-A) IDOR: a contributor uses their own geo-mashup-edit nonce to write/delete geolocation for an arbitrary post or user id; save_posted_object_location forces object_name from the attacker-named UI-manager class. Author's own '@todo add capability check' corroborates the missing ownership check. Low impact (geolocation metadata).",
   dynamic={"confirmed": False, "endpoint": "admin-ajax.php?action=geo_mashup_edit", "param": "geo_mashup_object_id",
     "evidence": "Static-confirmed by verifier: no current_user_can at ajax_edit/save_posted_object_location/DB sinks; only the user-bound nonce (obtainable from the attacker's own editor/profile page) gates it.",
     "escalation_attempted": "NO escalation: bounded to geolocation-metadata write/delete on arbitrary objects; no data theft/privesc."}))

# ---------------- record ----------------
ids = {}
for v in F:
    action = kb.record(v, CTX)
    fid = v.fingerprint()
    ids[fid] = (v.plugin, v.file, v.line, v.vuln_class, action)
    print(f"{action:10} {fid}  {v.plugin} {v.file}:{v.line} [{v.vuln_class}]")

print("\nIDS_FOR_CVE_RESOLVE:")
for fid,(pl,f,l,vc,a) in ids.items():
    print(f"{fid} {pl} {vc}")
