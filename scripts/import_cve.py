#!/usr/bin/env python3
"""
CVE backlog importer (Level-B learning helper).

Fetches recent WordPress-plugin CVEs from the NVD REST API (no auth), filters to
our target vulnerability classes (T1+T2), derives the wordpress.org slug, and writes
a normalized *backlog* for per-CVE code analysis (the actual code-level learning is
done by Claude reading each plugin version and recording a KB findings shard).

Source note: Wordfence Intelligence's free v2 feed was retired (410) and v3 now
requires auth (401), so we use NVD. NVD descriptions (largely Wordfence-CNA authored)
name the plugin, affected version and often the exact vector (param/route/shortcode).

Usage:
  python scripts/import_cve.py --days 120 --limit 100 --out <path.json>
"""
import argparse, json, re, ssl, sys, urllib.request, urllib.parse
from datetime import datetime, timedelta

sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

# target CWE -> our vuln_class (T1+T2). CSRF-only(352)/open-redirect(601)/info-disc(200) excluded.
CWE_CLASS = {
    "CWE-89": "sqli",
    "CWE-79": "xss",
    "CWE-918": "ssrf",
    "CWE-434": "file_upload",
    "CWE-22": "path_traversal", "CWE-23": "path_traversal", "CWE-36": "path_traversal",
    "CWE-98": "lfi", "CWE-73": "path_traversal",
    "CWE-502": "deserialize",
    "CWE-77": "rce", "CWE-78": "rce", "CWE-94": "rce", "CWE-95": "rce",
    "CWE-862": "broken_access_control", "CWE-863": "broken_access_control",
    "CWE-285": "broken_access_control", "CWE-639": "idor", "CWE-566": "broken_access_control",
    "CWE-287": "auth_bypass", "CWE-288": "auth_bypass", "CWE-306": "auth_bypass",
    "CWE-640": "auth_bypass", "CWE-269": "privilege_escalation",
    "CWE-266": "privilege_escalation", "CWE-268": "privilege_escalation",
}

# "different angle" map: classes we deliberately excluded / never learned in the T1+T2 runs.
OTHER_CWE_CLASS = {
    "CWE-352": "csrf",
    "CWE-601": "open_redirect",
    "CWE-200": "info_disclosure", "CWE-213": "info_disclosure",
    "CWE-359": "info_disclosure", "CWE-538": "info_disclosure",
    "CWE-611": "xxe",
    "CWE-1336": "ssti", "CWE-1334": "ssti",
    "CWE-362": "race_condition", "CWE-367": "race_condition",
    "CWE-330": "weak_randomness", "CWE-338": "weak_randomness", "CWE-331": "weak_randomness",
    "CWE-697": "type_juggling",
    "CWE-522": "credential_exposure", "CWE-312": "credential_exposure",
    "CWE-319": "credential_exposure", "CWE-256": "credential_exposure",
    "CWE-798": "hardcoded_credentials",
}

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "rt-cve-import/0.1 (local research)"})
    return json.load(urllib.request.urlopen(req, timeout=60, context=ssl.create_default_context()))


def _slug(cve):
    for r in cve.get("references", []):
        u = r.get("url", "")
        if "/plugins/" in u:
            return u.split("/plugins/")[1].split("/")[0].strip("/")
    return ""


def _english(cve):
    return next((x["value"] for x in cve.get("descriptions", []) if x["lang"] == "en"), "")


def _version(desc):
    for pat in (r"up to,? and including,?\s*v?([0-9][0-9.]*)",
                r"(?:before|prior to)\s+v?([0-9][0-9.]*)",
                r"<=\s*([0-9][0-9.]*)",
                r"in versions?\s+([0-9][0-9.]*)"):
        m = re.search(pat, desc, re.I)
        if m:
            return m.group(1).rstrip(".")
    return ""


_SLUG_CACHE = {}


def resolve_slug(name):
    """Map a plugin display name -> wordpress.org slug via the wp.org plugins API."""
    if not name:
        return ""
    if name in _SLUG_CACHE:
        return _SLUG_CACHE[name]
    slug = ""
    try:
        q = urllib.parse.urlencode({
            "action": "query_plugins",
            "request[search]": name, "request[per_page]": 2, "request[fields][]": "slug",
        })
        d = _get(f"https://api.wordpress.org/plugins/info/1.2/?{q}")
        plugins = d.get("plugins", [])
        if plugins:
            slug = plugins[0].get("slug", "")
    except Exception:
        slug = ""
    _SLUG_CACHE[name] = slug
    return slug


def fetch(days, keyword, offset_days=0):
    end = datetime.utcnow() - timedelta(days=offset_days)
    start = end - timedelta(days=days)
    out = []
    idx = 0
    while True:
        q = urllib.parse.urlencode({
            "keywordSearch": keyword,
            "pubStartDate": start.strftime("%Y-%m-%dT00:00:00.000"),
            "pubEndDate": end.strftime("%Y-%m-%dT00:00:00.000"),
            "resultsPerPage": 2000, "startIndex": idx,
        })
        d = _get(f"{NVD}?{q}")
        out.extend(d.get("vulnerabilities", []))
        total = d.get("totalResults", 0)
        idx += d.get("resultsPerPage", 0)
        print(f"  [nvd] fetched {len(out)}/{total}")
        if idx >= total or not d.get("vulnerabilities"):
            break
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--days", type=int, default=120)
    ap.add_argument("--limit", type=int, default=100)
    ap.add_argument("--keyword", default="wordpress plugin")
    ap.add_argument("--out", default="cve_backlog.json")
    ap.add_argument("--resolve", action="store_true", help="pre-resolve missing wp.org slugs (slow)")
    ap.add_argument("--offset-days", type=int, default=0, dest="offset_days",
                    help="shift the window back N days (e.g. 120 = the previous 120-day window)")
    ap.add_argument("--other", action="store_true",
                    help="different angle: filter to the classes we excluded/never learned (CSRF/redirect/info-disc/XXE/SSTI/race/crypto/type-juggling/creds)")
    ap.add_argument("--classes", default="",
                    help="comma list of vuln_class to keep (e.g. xxe,ssti,type_juggling). Narrows the CWE map result to only these classes -- use for rare classes that need many windows to accumulate.")
    ap.add_argument("--windows", type=int, default=1,
                    help="sweep N consecutive --days windows going back from --offset-days, deduping by CVE (accumulate rare classes across history). NVD caps each window at 120 days.")
    a = ap.parse_args()

    cmap = OTHER_CWE_CLASS if a.other else CWE_CLASS
    want = {c.strip() for c in a.classes.split(",") if c.strip()}  # empty = keep all mapped classes

    def build_rows(raw):
        out = []
        for v in raw:
            cve = v["cve"]
            desc = _english(cve)
            if "plugin" not in desc.lower():
                continue  # skip themes/core
            cwes = [dd["value"] for w in cve.get("weaknesses", [])
                    for dd in w.get("description", []) if dd["value"].startswith("CWE-")]
            cls = next((cmap[c] for c in cwes if c in cmap), None)
            if not cls:
                continue  # not one of our target classes
            if want and cls not in want:
                continue  # narrowed to specific rare classes
            name = ""
            for pat in (r"The (.+?) plugin for WordPress",
                        r"The (.+?) (?:plugin|Plugin)\b",
                        r"^(.+?) (?:plugin )?for WordPress"):
                m = re.search(pat, desc)
                if m:
                    name = m.group(1).strip()
                    break
            out.append({
                "cve": cve["id"],
                "published": cve.get("published", ""),
                "cwe": next((c for c in cwes if c in cmap), cwes[0] if cwes else ""),
                "vuln_class": cls,
                "slug": _slug(cve),
                "plugin_name": name,
                "affected_version": _version(desc),
                "desc": desc,
                "refs": [r["url"] for r in cve.get("references", [])][:4],
            })
        return out

    import time
    seen, rows = set(), []
    for w in range(max(1, a.windows)):
        off = a.offset_days + w * a.days
        print(f"[window {w+1}/{a.windows}] offset_days={off}")
        for r in build_rows(fetch(a.days, a.keyword, off)):
            if r["cve"] in seen:
                continue
            seen.add(r["cve"])
            rows.append(r)
        if a.windows > 1:
            time.sleep(6)  # respect NVD rate limit (5 req / 30s) across windows
    rows.sort(key=lambda r: r["published"], reverse=True)
    rows = rows[: a.limit]

    # resolve wp.org slug for entries that lack one (name -> slug via wp.org API).
    # Off by default (slow); resolve per-batch during analysis, or pass --resolve.
    if a.resolve:
        import time
        need = [r for r in rows if not r["slug"] and r["plugin_name"]]
        print(f"resolving {len(need)} slugs via wp.org ...")
        for r in need:
            r["slug"] = resolve_slug(r["plugin_name"])
            time.sleep(0.2)

    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(rows, f, ensure_ascii=False, indent=2)

    from collections import Counter
    by_class = Counter(r["vuln_class"] for r in rows)
    with_slug = sum(1 for r in rows if r["slug"])
    print(f"\nbacklog: {len(rows)} CVEs -> {a.out}")
    print(f"with wp.org slug from refs: {with_slug}/{len(rows)} (rest need name->slug lookup)")
    print("by class:", dict(by_class))


if __name__ == "__main__":
    main()
