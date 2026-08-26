#!/usr/bin/env python3
"""Record the confirmed finding from mVDP round 93455 (2026-08-27).
progress-planner 1.9.1 Editor arbitrary plugin install/activate via inverted boolean."""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from dataclasses import field
from rt.verifier import VerifiedFinding
from rt import kb

vf = VerifiedFinding(
    plugin="progress-planner",
    version="1.9.1",
    file="classes/class-plugin-installer.php",
    line=33,
    vuln_class="broken_access_control",
    sink="Plugin_Upgrader->install() / activate_plugin()",
    code=(
        "check_capabilities() returns true (bool) when user HAS install_plugins, "
        "otherwise a non-empty error string. install()/:33 and activate()/:95 guard with "
        "if (!$can_install) { wp_die(...); } — both branches are falsy under negation "
        "(!true===false, !'Sorry...'===false), so wp_die is never reached."
    ),
    engines=["engine1_manual", "engine3_dynamic"],
    agreement=True,
    guards=["check_ajax_referer('progress_planner','nonce') — only remaining guard; nonce leaked to Editors via dashboard widget"],
    verdict="confirmed",
    confidence="high",
    rationale=(
        "Inverted-boolean capability check makes the authorization gate inert. "
        "The only remaining guard is a nonce, and that nonce is localized to any user with "
        "edit_others_posts (Editors) via class-dashboard-widget-score.php:60 and class-enqueue.php:260. "
        "Dynamic verification: Editor installed+activated classic-widgets via AJAX endpoints."
    ),
    severity_hint="critical",
    diff="",
    verification=[
        {"method": "engine1_manual_read", "detail": (
            "class-plugin-installer.php:228-232 check_capabilities() returns bool true vs non-empty string. "
            "Lines 30-35 and 92-97 use if(!$can_install) which is falsy for both true and truthy string. "
            "Lines 21-22 register wp_ajax without privilege gate. "
            "class-base.php:102 gates dashboard widget on edit_others_posts (Editor has this).")},
        {"method": "engine3_dynamic", "detail": (
            "poc.py: baseline bogus action -> HTTP 400; Editor no-nonce -> -1; "
            "Editor with nonce -> install success:true + activate success:true. "
            "wp plugin list confirms classic-widgets active. Editor has install_plugins=NO.")},
        {"method": "escalation", "detail": (
            "Editor arbitrary plugin install/activate IS the terminal primitive -> RCE. "
            "An attacker installs a malicious plugin containing arbitrary PHP (webshell). "
            "No further chaining needed: install+activate = code execution on server. "
            "CVSS impact C:H/I:H/A:H with S:C (escapes Editor scope to full server).")},
    ],
    dynamic={
        "confirmed": True,
        "attacker_role": "editor (edit_others_posts, NO install_plugins)",
        "entry": "authed",
        "impact": "arbitrary plugin install+activate = RCE",
        "escalation_attempted": (
            "Editor arbitrary plugin install/activate IS the terminal primitive -> RCE. "
            "An attacker installs a malicious plugin containing arbitrary PHP (webshell). "
            "No further chaining needed: install+activate = code execution on server."),
    },
    source="$_POST['plugin_slug'] via wp_ajax_progress_planner_install_plugin",
    rule_id="manual-review-mvdp-93455",
)

result = kb.record(vf, {
    "round": "mvdp-93455-20260827",
    "band": "mvdp-scope",
    "seed": 93455,
    "mode": "mVDP",
})
print(f"progress-planner confirmed finding -> {result}")
print(f"  id: {vf.fingerprint()}")
