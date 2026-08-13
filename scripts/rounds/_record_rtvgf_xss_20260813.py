"""Record the real-time-validation-for-gravity-forms reflected XSS (confirmed, but DUPLICATE of CVE-2025-48329).

Dynamically confirmed in the Docker lab (GF framework stubbed to isolate the plugin's own render path).
CVE due diligence: DUPLICATE of CVE-2025-48329 (Reflected XSS, plugin <= 1.7.0), already public. Not
submitted, no poc/ package (duplicate). Recorded per protocol F-3-R (report the CVE result regardless
of conclusion; do not silently close a confirmed vuln).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

from rt import kb

f = kb.VerifiedFinding(
    plugin="real-time-validation-for-gravity-forms",
    version="1.7.0",
    file="admin/includes/class-lv-dashboard.php",
    line=69,
    vuln_class="xss",
    sink="echo",
    code='<div class="lv_dashboard_tab_content" id="<?php echo $selected; ?>">  // $selected = $_GET[\'tab\'] raw',
    engines=["engine1", "engine2", "engine3"],
    agreement=3,
    guards=["hook:GF settings page handler (RGForms::add_settings_page)", "capability:manage_options (to VIEW the page)"],
    verdict="confirmed",
    confidence=0.95,
    rationale=(
        "lv_validation_dashboard() sets $selected = (isset($_GET['tab']) ? $_GET['tab'] : 'pro') with NO "
        "sanitization (class-lv-dashboard.php:55) and echoes it raw into an HTML id attribute at line 69 "
        "(id=\"<?php echo $selected; ?>\") and into an include path at line 71.  The render is registered "
        "as a Gravity Forms settings-page handler via RGForms::add_settings_page(handler=>lv_validation_"
        "dashboard) (line 38), reached at admin.php?page=gf_settings&subview=real-time-validation&tab=<x> "
        "by a manage_options user.  Because 'tab' is a NAMED GET parameter, PHP url-decodes it into $_GET, "
        "so special characters reach the output raw (unlike a REQUEST_URI reflection, which browsers keep "
        "percent-encoded on delivery).  WordPress magic-quotes slashes the '\"' to '\\\"', but backslash is "
        "not an HTML escape, so the '\"' still closes the id attribute and the injected <script> executes."
    ),
    severity_hint="medium",
    diff='- <div class="lv_dashboard_tab_content" id="<?php echo $selected; ?>">\n'
         '+ <div class="lv_dashboard_tab_content" id="<?php echo esc_attr( $selected ); ?>">\n'
         '  // and validate $selected against an allowlist of known tab names before using it in the include at line 71',
    verification=[
        {"method": "manual-review",
         "detail": "class-lv-dashboard.php:55 $selected=$_GET['tab'] unsanitized -> :69 echo into id attr; "
                   "page gated manage_options (GF settings handler). Named GET param => PHP-decoded => raw."},
        {"method": "dynamic",
         "detail": "Docker lab: GF framework stubbed (GFForms/RGForms/rgget) to isolate the plugin's own "
                   "code; probe submenu invoked LV_dashboard::lv_validation_dashboard() at manage_options. "
                   "GET ?tab=%22%3E%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E returned "
                   "id=\"\\\"><script>alert(document.cookie)</script>\"> in the body (unescaped, < and > NOT "
                   "HTML-encoded); control tab=pro returned id=\"pro\". Script element executes."},
        {"method": "chain",
         "detail": "Chain conclusion: reflected XSS in a manage_options page => attacker (unauthenticated, "
                   "crafts the URL) phishes an administrator; the JS runs with the admin's session and can "
                   "create a rogue administrator / install a plugin => full site compromise. Does NOT lower "
                   "the attacker privilege floor (still needs an admin victim to click). Impact ceiling is "
                   "admin-context script execution; recorded severity stays at the reflected-XSS base."},
    ],
    dynamic={"confirmed": True, "escalation_attempted": True,
             "attacker_role": "unauthenticated (delivers crafted link)",
             "victim_role": "administrator (manage_options)",
             "impact": "arbitrary JS in admin browser -> session/site takeover via social engineering",
             "not_reached": "no unauthenticated VIEW of the page; requires an admin to click"},
    source="$_GET['tab']",
    rule_id="reflected-xss/named-get-param-into-attr",
)
print("record ->", kb.record(f, {"round": "2026-08-13_r3", "band": "1000-50000", "seed": 30028,
                                 "cve": "CVE-2025-48329 (duplicate)"}))
print("finding id ->", f.fingerprint() if hasattr(f, "fingerprint") else getattr(f, "id", "?"))
