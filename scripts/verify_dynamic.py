#!/usr/bin/env python
"""Engine 3: dynamically verify a plugin's static candidates against the LOCAL
Docker WordPress, then persist honest results (confirmed / not_confirmed /
unreached) back to the knowledge base.

Prereqs: target stack up (cd target/wordpress && docker compose up -d), plugin installed &
activated, admin creds set (see scripts/install_target_plugin.sh).

Usage:
  python scripts/verify_dynamic.py wp-mail-smtp
  python scripts/verify_dynamic.py wordpress-seo --classes ssrf,lfi
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
except Exception:
    pass

from rt import config, kb, dynamic  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("slug")
    ap.add_argument("--classes", help="comma list to limit vuln classes (e.g. ssrf,lfi,xss)")
    ap.add_argument("--target", default=config.TARGET_URL)
    args = ap.parse_args()

    root = config.PLUGINS_DIR / args.slug
    if not root.exists():
        print(f"plugin source not found: {root} (run scan_plugin first)")
        return 1

    cands = kb.candidates_for_plugin(args.slug)
    if args.classes:
        want = {c.strip() for c in args.classes.split(",")}
        cands = [c for c in cands if c.get("vuln_class") in want]
    if not cands:
        print(f"no stored candidates for {args.slug} (run: python scripts/scan_plugin.py {args.slug})")
        return 0

    print(f"Dynamic verification: {args.slug} — {len(cands)} candidate(s) on {args.target}")
    session = dynamic.WPSession(args.target)
    if not session.login():
        print("  [FAIL] admin login failed; is the plugin/admin set up? (install_target_plugin.sh)")
        return 1
    print("  [ok] logged in as admin")

    disc = dynamic.discover(root)
    print(f"  [discover] ajax={len(disc['ajax'])} admin_post={len(disc['admin_post'])} "
          f"rest={len(disc['rest'])} pages={len(disc['pages'])}")

    # harvest nonces from discovered admin pages
    nonces: list[str] = []
    for pg in disc["pages"][:8]:
        _, body, _ = session.get(f"{session.base}/wp-admin/admin.php?page={pg}")
        nonces += session.harvest_nonces(body)
    nonces = list(dict.fromkeys(nonces))
    print(f"  [nonce] harvested {len(nonces)} nonce token(s)")

    summary = {"confirmed": 0, "not_confirmed": 0, "unreached": 0}
    for c in cands:
        dyn = dynamic.verify_finding(session, c, root, disc, nonces)
        payload = {
            "xss": dynamic.XSS_PAYLOAD,
            "sqli": dynamic.SQL_PAYLOAD,
            "lfi": "../../../../../../var/www/html/wp-config.php",
            "path_traversal": "../../../../../../var/www/html/wp-config.php",
            "ssrf": "http://host.docker.internal:<port>/<token> (callback)",
            "open_redirect": f"http://{dynamic.REDIR_HOST}/",
            "header_injection": f"http://{dynamic.REDIR_HOST}/",
            "broken_access_control": "unauthenticated request (no session/nonce) to the nopriv handler",
        }.get(c.get("vuln_class"), "")
        kb.apply_dynamic(c["id"], dyn, payload)
        summary[dyn["verdict"]] = summary.get(dyn["verdict"], 0) + 1
        icon = {"confirmed": "🔴 CONFIRMED", "not_confirmed": "⚪ not-confirmed",
                "unreached": "· unreached"}[dyn["verdict"]]
        print(f"  {icon}  {c['vuln_class']}/{c['sink']} @ {c['file']}:{c['line']}"
              f"  (tried {dyn['tried']}) {('- '+dyn['endpoint']+' p='+dyn['param']) if dyn['confirmed'] else ''}")
        if dyn["evidence"]:
            print(f"       evidence: {dyn['evidence']}")

    print("\n======================================")
    print(f"Dynamic Round Summary — {args.slug}")
    print(f"Confirmed:       {summary['confirmed']}")
    print(f"Not confirmed:   {summary['not_confirmed']}  (evidence toward false positive)")
    print(f"Unreached:       {summary['unreached']}  (no entry point triggered)")
    print(f"KB updated:      findings.json (+ payloads.json)")
    print("======================================")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
