#!/usr/bin/env python3
"""Record the confirmed-but-NOT-SUBMITTED mVDP-round finding (seed 5711999, 2026-08-30b).
checkview unauth marker-write: dynamically confirmed, but marginal + likely-duplicate of the
patched <=2.1.0 BAC + Patchstack CIA-floor-out -> recorded honestly, NOT submitted."""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
from rt import kb
from rt.verifier import VerifiedFinding

CTX = {"wordpress": "6.x", "php": "8.x", "os": "win32/docker (rt_wordpress_wp)", "docker_image": "wordpress:latest"}

def vf(**k):
    k.setdefault("code",""); k.setdefault("engines",["engine1-subagent","engine3-dynamic","engine5-nday"])
    k.setdefault("agreement",True); k.setdefault("guards",[]); k.setdefault("verdict","confirmed")
    k.setdefault("confidence","high"); k.setdefault("diff",""); k.setdefault("source",""); k.setdefault("rule_id","manual-mvdp")
    return VerifiedFinding(**k)

F = []
F.append(vf(plugin="checkview", version="2.3.3",
   file="includes/class-checkview.php", line=380, vuln_class="broken_access_control",
   sink="update_option($visitor_ip,'checkview-saas',true) gated by isset($_REQUEST['checkview_test_id']) — unauthenticated, unsigned; autoloaded option write",
   severity_hint="medium",
   rationale="Unauthenticated persistent (autoloaded) option write. On every request load_dependencies() runs; the disjunct isset($_REQUEST['checkview_test_id']) (unsigned, no JWT) causes update_option(REMOTE_ADDR,'checkview-saas',autoload=yes). The sole consumer checkview_my_hcap_activate() (checkview-helper-functions.php:72) returns false for the 'hcap_activate' filter when get_option($ip)==='checkview-saas', i.e. DISABLES hCaptcha for that IP. IP is REMOTE_ADDR (not spoofable — get_visitor_ip returns the last header = REMOTE_ADDR), so an attacker sets the marker only for their own IP (or the shared edge IP under a CDN). Impact: anti-bot (hCaptcha) bypass for the caller's IP + autoloaded wp_options bloat via many source IPs (CWE-770).",
   dynamic={"confirmed": True, "endpoint": "GET /?checkview_test_id=<any> (unauthenticated, no cookies)", "param": "checkview_test_id",
     "evidence": "Lab (rt_wordpress_wp, checkview 2.3.3 active). Clean before/after with negative control: reset -> 0 options with value 'checkview-saas'; unauth GET / with NO param -> still 0 (negative control isolates the trigger); unauth GET /?checkview_test_id=rtpoc (no cookies) -> exactly 1 option created: key=172.19.0.1 (the request REMOTE_ADDR) value='checkview-saas' autoload=on. Lab cleaned afterward.",
     "escalation_attempted": "CHAINED to hCaptcha-disable (code-verified consumer at checkview-helper-functions.php:72, hcap_activate filter) + autoloaded-option bloat. Impact bounded: marker keyed by own REMOTE_ADDR (not attacker-chosen), so no arbitrary-option overwrite / no siteurl DoS; the broad test-mode abuse was closed in 2.2.0 by requiring RS256-signed is_bot(). DEDUP/CVE-DD: NOT SUBMITTED. Patchstack DB shows 1 patched 'Broken Access Control <=2.1.0' (fixed 2.2.0) = WPScan 'Missing Authorization <2.2.0 CVSS 5.3'; same class+score. n-day diff (engine5): the marker-write is IDENTICAL in 2.1.0 (line 272-273) and 2.3.3 (line 380-381) — the 2.2.0 security fix hardened is_bot() (RS256) but never touched this unsigned ?checkview_test_id marker-write, so this narrow residual path (per-IP hCaptcha disable + options bloat) survived. It is either an intended/overlooked residual of the patched design flaw or a low-value regression-adjacent path. venue.py: Patchstack standard + mVDP both CONDITIONAL and likely REJECT (CVSS 5.3<6.0 single Low CIA, settings-change needs significant-site-impact); Wordfence OUT (installs<threshold); only WPScan IN but with high duplicate-risk vs the patched <=2.1.0 BAC. Per protocol (no AI-assumption submissions; Patchstack auto-bans incorrect assumptions), NOT submitted pending a human read of the prior advisory to confirm distinctness. CVSS 3.1 5.3 AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N."}))

ids={}
for v in F:
    action=kb.record(v,CTX); fid=v.fingerprint(); ids[fid]=(v.plugin,v.vuln_class,action)
    print(f"{action:10} {fid}  {v.plugin} {v.file}:{v.line} [{v.vuln_class}]")
print("\nIDS_FOR_CVE_RESOLVE:")
for fid,(pl,vc,a) in ids.items(): print(f"{fid} {pl} {vc}")
