#!/usr/bin/env python3
"""Record the confirmed mVDP-round finding into the KB (seed 6270313, 2026-08-28c)."""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
from rt import kb
from rt.verifier import VerifiedFinding

CTX = {"wordpress": "6.x", "php": "8.x", "os": "win32/docker (rt_wordpress_wp)",
       "docker_image": "wordpress:latest"}

def vf(**k):
    k.setdefault("code", ""); k.setdefault("engines", ["engine1-subagent", "engine3-dynamic", "engine3-browser"])
    k.setdefault("agreement", True); k.setdefault("guards", []); k.setdefault("verdict", "confirmed")
    k.setdefault("confidence", "high"); k.setdefault("diff", ""); k.setdefault("source", "")
    k.setdefault("rule_id", "manual-mvdp")
    return VerifiedFinding(**k)

F = []

# ---------------- text-typing 2.1.0 ----------------
F.append(vf(plugin="text-typing", version="2.1.0",
   file="build/view.js", line=1, vuln_class="stored-xss",
   sink="React dangerouslySetInnerHTML:{__html:r+'&nbsp;'} on block attrs prefixText/suffixText + typed.js contentType:'html' on typingContents[].text; attrs delivered via build/render.php:11 data-attributes=esc_attr(wp_json_encode($attributes))",
   severity_hint="medium",
   rationale="Authenticated (Contributor+) Stored XSS via double-encoding that bypasses wp_kses_post. The ttb/text-typing block renders user-controlled attributes (prefixText, suffixText, typingContents[].text) as HTML client-side: render.php:11 emits data-attributes='esc_attr(wp_json_encode($attributes))' and build/view.js does JSON.parse(dataset.attributes) then dangerouslySetInnerHTML (prefix/suffix) and typed.js contentType:'html' (typing contents). Because the attribute value is HTML-entity-decoded once by the browser when it reads the attribute, an entity-encoded payload '&lt;img src=x onerror=...&gt;' stored by the attacker (a) survives wp_kses_post at save time (kses treats '&lt;img onerror&gt;' as text, not a tag, so the onerror is NOT stripped), and (b) is reconstituted into a live <img onerror> element when assigned to innerHTML. Contributors lack unfiltered_html yet the payload survives; no plugin-level output escaping of these attributes exists.",
   dynamic={"confirmed": True, "endpoint": "[text-typing id=N] shortcode / ttb/text-typing block front-end render", "param": "block attribute prefixText",
     "evidence": "Lab (rt_wordpress_wp, text-typing 2.1.0). As contributor 'tt_contrib' (current_user_can('unfiltered_html')==false) saved a text-typing post with prefixText='&lt;img src=x onerror=window.xssPwned=document.domain&gt;'. Stored post_content retained onerror (survived wp_kses_post: '\\u0026lt;img ... onerror=window.xssPwned=document.domain\\u0026gt;'). Admin published the pending post; shortcode [text-typing id=203] placed on a public Page. Real browser load of the page: window.xssPwned=='localhost' (onerror executed), .prefixText.innerHTML == '<img src=\"x\" onerror=\"window.xssPwned=document.domain\">&nbsp;' (live img element injected), injected_img_count=1. XSS executes for unauthenticated visitors. Lab data cleaned afterward.",
     "escalation_attempted": "CHAINED: contributor-stored payload executes JS in the browser of any visitor rendering the block (unauthenticated front-end once the page is public) and of any editor/admin who previews the pending post -> session-riding actions in a higher-privileged context (create admin user / plant backdoor) = contributor->admin escalation potential. Scope:Changed (executes in victim browser). Bounded by needing the block/shortcode to be rendered on a viewed page. NOT a duplicate: Patchstack DB (0 present/0 patched) and WPScan (0) for slug 'text-typing' by bPlugins; the CVE-2025-22315 'Typing Text <=1.2.7' is a DIFFERENT slug 'typing-text'. Probably NEW. CVSS 3.1 6.4 AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N."}))

ids = {}
for v in F:
    action = kb.record(v, CTX)
    fid = v.fingerprint()
    ids[fid] = (v.plugin, v.file, v.line, v.vuln_class, action)
    print(f"{action:10} {fid}  {v.plugin} {v.file}:{v.line} [{v.vuln_class}]")

print("\nIDS_FOR_CVE_RESOLVE:")
for fid,(pl,f,l,vc,a) in ids.items():
    print(f"{fid} {pl} {vc}")
