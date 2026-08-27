#!/usr/bin/env python3
"""Record the confirmed mVDP-round finding into the KB (seed 8463187, 2026-08-28)."""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
from rt import kb
from rt.verifier import VerifiedFinding

CTX = {"wordpress": "6.x", "php": "8.x", "os": "win32/docker (rt_wordpress_wp)",
       "docker_image": "wordpress:latest"}

def vf(**k):
    k.setdefault("code", ""); k.setdefault("engines", ["engine1-subagent", "engine3-dynamic"])
    k.setdefault("agreement", True); k.setdefault("guards", []); k.setdefault("verdict", "confirmed")
    k.setdefault("confidence", "high"); k.setdefault("diff", ""); k.setdefault("source", "")
    k.setdefault("rule_id", "manual-mvdp")
    return VerifiedFinding(**k)

F = []

# ---------------- sky-elementor-addons 3.8.4 ----------------
F.append(vf(plugin="sky-elementor-addons", version="3.8.4",
   file="includes/features/class-duplicator.php", line=101, vuln_class="sqli",
   sink="INSERT INTO {$wpdb->postmeta} (...) VALUES ( $new_post_id, '{$meta_info->meta_key}', '{$meta_value}' ) via $wpdb->query() — meta_key interpolated WITHOUT escaping (only meta_value is wp_slash'd)",
   severity_hint="high",
   rationale="Second-order SQL injection in the 'Duplicate Post' feature. duplicate_edit_post() reads all source-post meta then rebuilds a raw multi-VALUES INSERT string, single-quoting meta_key but never escaping it (wp_slash is applied only to meta_value). A contributor/author can persist a single-quote-bearing meta_key on their OWN post via the core Custom Fields metabox (add_post_meta stores the key verbatim). The low-priv attacker cannot self-trigger (the row-action link + its wp_nonce are rendered only to edit_others_posts/manage_options, and the nonce check precedes the capability branch), so this is a stored/second-order SQLi that fires when a privileged user (editor/admin) clicks 'Duplicate Post' on the attacker's post.",
   dynamic={"confirmed": True, "endpoint": "admin.php?action=sky_duplicate_as_draft (Duplicate Post row action)", "param": "postmeta meta_key (planted via Custom Fields)",
     "evidence": "Lab (rt_wordpress_wp, plugin 3.8.4 + elementor active): author uid51 owns post197 with meta_key=\"zz','1'),(0,'sqli_proof',(SELECT user_pass FROM wp_users WHERE ID=1))-- -\" (stored verbatim: quoted meta_key persisted YES). Admin (uid1) invokes Duplicator::duplicate_edit_post(197) => the crafted INSERT executes and creates postmeta row post_id=0 meta_key='sqli_proof' meta_value=$wp$2y$10$mzY3cIZVOFjhIxVAixzGPO9UZA/LqQstgI5hKPM1mX9k/lZ1L6Xz6 == wp_users.ID=1 user_pass (match=YES). Test artifacts cleaned up afterward.",
     "escalation_attempted": "CHAINED: the injected sub-SELECT exfiltrated the administrator's password hash into an attacker-readable postmeta row (Confidentiality:High demonstrated). The same unescaped INSERT gives arbitrary SQL read/write in the wp_postmeta context — an attacker can also inject usermeta/options rows (e.g. wp_capabilities) or read secret keys/other users' data, i.e. potential privilege escalation to admin. Precondition/limiter: requires a privileged victim (edit_others_posts/manage_options) to duplicate the attacker's post — no unauth self-exploitation; UI:R by a higher-priv user. NOT a duplicate: WPScan (10 vulns) + Patchstack DB (0 present/10 patched) list only XSS/authz/CSRF for this plugin, none SQLi and none in the duplicator; latest version 3.8.4 affected. Probably NEW."}))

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
