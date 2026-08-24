"""Regression for scripts/check_poc.py — the mechanical PoC-format linter.

The linter exists because the SAME format error recurred (2026-07-26 R55,
2026-08-19): PoC files written from memory / by copying a prior wrong output
instead of POC_FORMAT.md §3-3. Each case below is a concrete violation the
linter must catch, plus a clean package it must NOT false-flag.

Run:  python scripts/tests/test_check_poc.py
"""
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

import check_poc  # noqa: E402

fails = 0


def _write(pkg, name, text):
    with open(os.path.join(pkg, name), "w", encoding="utf-8") as fh:
        fh.write(text)


# ── a clean, spec-conforming package (must pass with 0 errors) ───────────────
GOOD_SUBMIT = """# Submission Pack — Demo Plugin <= 1.0 · unauth stored XSS

## 제출처
**Wordfence + WPScan.**

# A. PATCHSTACK
```
Component slug
demo-plugin
```
```
Pre-requisite
Unauthenticated
```
```
OWASP 2021: Vulnerability class
A3: Injection
```
```
OWASP 2021: Vulnerability type
Cross Site Scripting (XSS)
```
```
Vulnerability description
An unauthenticated user stores JS that runs site-wide.
```
```
How to reproduce
curl -s -X POST "https://TARGET/wp-admin/admin-ajax.php" --data "action=demo&x=<script>alert(1)</script>"
```

# B. WPSCAN
```
Title
Demo Plugin <= 1.0 - unauth stored XSS
```
```
Vulnerability type
XSS
```
```
Min Required Access
Unauthenticated
```
```
PoC (cURL)
curl -s -X POST "https://TARGET/wp-admin/admin-ajax.php" --data "action=demo&x=<script>alert(1)</script>"
```

# C. WORDFENCE
```
Vulnerability Type
Stored Cross-Site Scripting (XSS)
```
```
Proof of Concept  [type: script:python]
import requests
def main():
    requests.post("http://localhost:8080/wp-admin/admin-ajax.php", data={"action": "demo"})
```
```
Impact Statement
An unauthenticated user can store JavaScript that runs in the admin session.
```
```
Authentication Level Required
none
```
```
Environment / configuration
WordPress 7.0.1, PHP 8.3. Required to trigger: the plugin active.
```
"""

GOOD_VERIFY = """# 직접 확인 가이드 — Demo Plugin 1.0 저장형 XSS (로컬 전용)

> 로컬 랩 전용.

## 이게 무슨 취약점인가요? (한 줄)
설명.

## 어떻게 증명하나요? (핵심 아이디어)
설명.

## 준비 상태
설명.

### 재실습 준비
명령.

## 방법 A — 버튼
설명.

## 방법 B — 명령어
설명.

## 📄 어느 코드에서 터지나요? (취약 지점)
설명.

## 정리 (확인 다 끝난 뒤)
명령.

## 기대 결과 요약
표.

## 한 줄 결론
결론.
"""

GOOD_HELPER = """<?php
if ( isset( $_GET['rt_demo-plugin_verify'] ) && current_user_can( 'manage_options' ) ) {
    echo '&#x1F534; pwned';
}
"""

GOOD_POC = """#!/usr/bin/env python
\"\"\"Demo Plugin <= 1.0 unauth stored XSS. LOCAL LAB ONLY.\"\"\"
import argparse
ap = argparse.ArgumentParser()
ap.add_argument('--url', default='http://localhost:8080')
"""


def make_good(pkg):
    _write(pkg, "submit.md", GOOD_SUBMIT)
    _write(pkg, "VERIFY.md", GOOD_VERIFY)
    _write(pkg, "helper.php", GOOD_HELPER)
    _write(pkg, "poc.py", GOOD_POC)


def check(name, cond):
    global fails
    print("%s  %s" % ("PASS" if cond else "FAIL", name))
    if not cond:
        fails += 1


with tempfile.TemporaryDirectory() as td:
    # ---- clean package ----
    good = os.path.join(td, "wp_demo-plugin_1.0_unauth-stored-xss")
    os.makedirs(good)
    make_good(good)
    rep = check_poc.check_package(good)
    errs = [m for _, m in rep.errors]
    check("clean package has 0 errors", len(errs) == 0)
    if errs:
        for e in errs:
            print("        unexpected error:", e)

    # ---- Patchstack: Vulnerability title form field must be flagged ----
    bad = os.path.join(td, "wp_demo-plugin_1.0_bad")
    os.makedirs(bad)
    make_good(bad)
    _write(bad, "submit.md", GOOD_SUBMIT.replace(
        "```\nVulnerability description\n",
        "```\nVulnerability title\nDemo Plugin <= 1.0 - XSS\n```\n```\nVulnerability description\n"))
    rep = check_poc.check_package(bad)
    check("flags Patchstack 'Vulnerability title' form field",
          any("Vulnerability title" in m for _, m in rep.errors))

    # ---- Patchstack: Pre-requisite 'None' must be an error ----
    bad2 = os.path.join(td, "wp_demo-plugin_1.0_bad2")
    os.makedirs(bad2)
    make_good(bad2)
    _write(bad2, "submit.md", GOOD_SUBMIT.replace(
        "Pre-requisite\nUnauthenticated", "Pre-requisite\nNone"))
    rep = check_poc.check_package(bad2)
    check("flags Patchstack Pre-requisite 'None'",
          any("Pre-requisite" in m and "None" in m for _, m in rep.errors))

    # ---- Patchstack: 'Missing Authorization' type (not in enum) ----
    bad3 = os.path.join(td, "wp_demo-plugin_1.0_bad3")
    os.makedirs(bad3)
    make_good(bad3)
    _write(bad3, "submit.md", GOOD_SUBMIT.replace(
        "OWASP 2021: Vulnerability type\nCross Site Scripting (XSS)",
        "OWASP 2021: Vulnerability type\nMissing Authorization"))
    rep = check_poc.check_package(bad3)
    check("flags Patchstack type 'Missing Authorization' with a hint",
          any("42-value enum" in m and "Broken Access Control" in m for _, m in rep.errors))

    # ---- leftover template placeholder ----
    bad4 = os.path.join(td, "wp_demo-plugin_1.0_bad4")
    os.makedirs(bad4)
    make_good(bad4)
    _write(bad4, "poc.py", GOOD_POC.replace(
        "Demo Plugin <= 1.0", "<Plugin Name> <= <version>"))
    rep = check_poc.check_package(bad4)
    check("flags leftover placeholder <Plugin Name>",
          any("<Plugin Name>" in m for _, m in rep.errors))

    # ---- missing VERIFY section ----
    bad5 = os.path.join(td, "wp_demo-plugin_1.0_bad5")
    os.makedirs(bad5)
    make_good(bad5)
    _write(bad5, "VERIFY.md", GOOD_VERIFY.replace("## 한 줄 결론\n결론.\n", ""))
    rep = check_poc.check_package(bad5)
    check("flags missing VERIFY '## 한 줄 결론' section",
          any("한 줄 결론" in m for _, m in rep.errors))

    # ---- inline mention of a section name must NOT be a false positive ----
    bad6 = os.path.join(td, "wp_demo-plugin_1.0_ok_inline")
    os.makedirs(bad6)
    make_good(bad6)
    _write(bad6, "VERIFY.md", GOOD_VERIFY.replace(
        "> 로컬 랩 전용.",
        "> 로컬 랩 전용. 확인 후 `## 정리` 로 되돌린다."))
    rep = check_poc.check_package(bad6)
    check("inline '## 정리' mention does not trigger out-of-order",
          not any("out of order" in m for _, m in rep.warns))

    # ---- section out of order (real) ----
    bad7 = os.path.join(td, "wp_demo-plugin_1.0_bad7")
    os.makedirs(bad7)
    make_good(bad7)
    swapped = GOOD_VERIFY.replace(
        "## 정리 (확인 다 끝난 뒤)\n명령.\n\n## 기대 결과 요약\n표.\n",
        "## 기대 결과 요약\n표.\n\n## 정리 (확인 다 끝난 뒤)\n명령.\n")
    _write(bad7, "VERIFY.md", swapped)
    rep = check_poc.check_package(bad7)
    check("flags a genuinely out-of-order section",
          any("out of order" in m for _, m in rep.warns))

    # ---- Wordfence 'Proof of Concept' left as the paste-instruction (2026-08-24) ----
    bad8 = os.path.join(td, "wp_demo-plugin_1.0_bad8")
    os.makedirs(bad8)
    make_good(bad8)
    _write(bad8, "submit.md", GOOD_SUBMIT.replace(
        "Proof of Concept  [type: script:python]\nimport requests\n"
        "def main():\n    requests.post(\"http://localhost:8080/wp-admin/admin-ajax.php\", data={\"action\": \"demo\"})",
        "Proof of Concept  [type: script:python]\n(poc.py 내용을 붙여넣는다)"))
    rep = check_poc.check_package(bad8)
    check("flags Wordfence PoC left as the paste-instruction",
          any("placeholder" in m and "poc.py" in m for _, m in rep.errors))

    # ---- Patchstack 'How to reproduce' with no curl and no <form> (2026-08-24) ----
    bad9 = os.path.join(td, "wp_demo-plugin_1.0_bad9")
    os.makedirs(bad9)
    make_good(bad9)
    _write(bad9, "submit.md", GOOD_SUBMIT.replace(
        'How to reproduce\ncurl -s -X POST "https://TARGET/wp-admin/admin-ajax.php" '
        '--data "action=demo&x=<script>alert(1)</script>"',
        "How to reproduce\nOpen the page and the payload runs. (no request shown)"))
    rep = check_poc.check_package(bad9)
    check("flags Patchstack 'How to reproduce' with no curl/form",
          any("How to reproduce" in m and "no curl" in m for _, m in rep.errors))

    # ---- Patchstack 'How to reproduce' with '# 1.' Markdown H1 step numbering (2026-08-24) ----
    bad10 = os.path.join(td, "wp_demo-plugin_1.0_bad10")
    os.makedirs(bad10)
    make_good(bad10)
    _write(bad10, "submit.md", GOOD_SUBMIT.replace(
        'How to reproduce\ncurl -s -X POST "https://TARGET/wp-admin/admin-ajax.php" '
        '--data "action=demo&x=<script>alert(1)</script>"',
        'How to reproduce\n# 1. Baseline\ncurl -s "https://TARGET/?x=1"\n# 2. Attack\n'
        'curl -s -X POST "https://TARGET/wp-admin/admin-ajax.php" '
        '--data "action=demo&x=<script>alert(1)</script>"'))
    rep = check_poc.check_package(bad10)
    check("warns Patchstack 'How to reproduce' with '# 1.' H1 step numbering",
          any("# N." in m and "H1" in m for _, m in rep.warns))

print()
if fails:
    print(f"FAILED: {fails} case(s)")
    sys.exit(1)
print("all check_poc regression cases passed")
