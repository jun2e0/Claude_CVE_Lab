"""Re-run the curl-SSRF backlog scan in Python.

The shell `grep -r` version timed out on this filesystem (2,343 plugin dirs on
Windows) and returned an empty result that LOOKED like "0 hits" - the exact
silent-false-negative shape that has bitten this project twice today. Python
walks the tree itself and reports progress, so an incomplete run is visible.
"""
import re, sys, time
from pathlib import Path
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

ROOT = Path("platforms/wordpress/plugins")
URL_RE = re.compile(rb"CURLOPT_URL")
VAR_RE = re.compile(rb"CURLOPT_URL\s*,\s*\$")
SRC_RE = re.compile(rb"\$_(GET|POST|REQUEST|COOKIE)\b")

any_url = varform = both = files = 0
hits = []
t0 = time.time()
for i, d in enumerate(sorted(p for p in ROOT.iterdir() if p.is_dir())):
    for php in d.rglob("*.php"):
        try:
            b = php.read_bytes()
        except Exception:
            continue
        files += 1
        if not URL_RE.search(b):
            continue
        any_url += 1
        if VAR_RE.search(b):
            varform += 1
            if SRC_RE.search(b):
                both += 1
                hits.append(str(php))
    if i % 300 == 0:
        print(f"  ...{i} dirs, {files} php, CURLOPT_URL files={any_url} "
              f"var-form={varform} var+source={both}  ({time.time()-t0:.0f}s)")

print(f"\nDONE dirs scanned, php files={files}")
print(f"files containing CURLOPT_URL      : {any_url}")
print(f"  of those, 'CURLOPT_URL, $var'   : {varform}")
print(f"  of those, also a request source : {both}")
# Write EVERY hit to a file - printing only the first 40 (as this did) means the
# operator silently loses the rest, which is the same class of problem as the
# timeout that produced the false "0 hits" this script was written to replace.
out = Path(".cache") / "backlog_curl_hits.txt"
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text("\n".join(hits), encoding="utf-8")
print(f"all {len(hits)} hit paths written to {out}")
for h in hits[:40]:
    print("   ", h)
