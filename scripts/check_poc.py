#!/usr/bin/env python
"""check_poc.py - lint a PoC package (submit.md / VERIFY.md / helper.php / poc.py)
against the fixed format in POC_FORMAT.md.

This is the MECHANICAL backstop for a recurring self-error: writing PoC files
from memory or by copying a prior (wrong) output instead of the spec. The same
class of mistake recurred on 2026-07-26 (R55) and 2026-08-19 (this file was
written right after), so - following the project's philosophy that documentation
alone lets me drift - the rules are enforced here in code.

Source of truth for every enum below is POC_FORMAT.md §3-3 (DOM-extracted form
values). If Patchstack/WPScan/Wordfence change their forms, update BOTH there and
here.

Usage:
  python scripts/check_poc.py poc/wp_<slug>_<ver>_<type>/     # one package
  python scripts/check_poc.py --all                            # every poc/ package
  python scripts/check_poc.py <dir> --strict                   # warnings -> failures

Exit code: 0 = clean (no errors), 1 = at least one ERROR (or WARN under --strict).
ERRORs are clear-cut spec violations; WARNs are judgment calls to eyeball.
"""
import argparse
import os
import re
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

# ── enums, verbatim from POC_FORMAT.md §3-3 (do not paraphrase) ──────────────
PS_PREREQ = {"Unauthenticated", "Subscriber", "Customer", "Custom role",
              "Contributor", "Author", "Editor", "Administrator",
              "Super admin", "Shop manager"}
# Contributor–Shop manager are aria-disabled for the standard Bug Bounty program
# but selectable for mVDP submissions.

PS_CLASS = {
    "A1: Broken Access Control", "A2: Cryptographic Failures", "A3: Injection",
    "A4: Insecure Design", "A5: Security Misconfiguration",
    "A6: Vulnerable and Outdated Components",
    "A7: Identification and Authentication Failures",
    "A8: Software and Data Integrity Failures",
    "A9: Security Logging and Monitoring Failures",
    "A10: Server-Side Request Forgery (SSRF)",
}

PS_TYPE = {
    "SQL Injection", "Cross Site Scripting (XSS)", "Remote File Inclusion",
    "Local File Inclusion", "Session Hijacking", "Cross Site Request Forgery (CSRF)",
    "Open Redirection", "Bypass Vulnerability", "Multiple Vulnerabilities", "Unknown",
    "Arbitrary File Download", "Sensitive Data Exposure", "Arbitrary Code Execution",
    "Arbitrary File Upload", "Server Side Request Forgery (SSRF)",
    "Full Path Disclosure (FPD)", "Directory Traversal", "Denial of Service Attack",
    "Direct static code injection", "CRLF Injection", "PHP Object Injection",
    "XML External Entity (XXE)", "Insecure Direct Object References (IDOR)",
    "Remote Code Execution (RCE)", "Unvalidated Redirects and Forwards",
    "Privilege Escalation", "CSV Injection", "Deserialization of untrusted data",
    "Other Vulnerability Type", "Broken Authentication", "Arbitrary File Deletion",
    "Content Spoofing", "Clickjacking", "Enumeration", "Arbitrary Content Deletion",
    "Cross-Frame Scripting (XFS)", "Content Injection", "Backdoor", "Settings Change",
    "Broken Access Control", "Path Traversal", "Race Condition",
}

WPSCAN_TYPE = {
    "AUTHBYPASS", "BYPASS", "CSRF", "FPD", "LFI", "MULTI", "RCE", "REDIRECT", "RFI",
    "SQLI", "SSRF", "UNKNOWN", "UPLOAD", "XSS", "XXE", "DOS", "PRIVESC",
    "OBJECT INJECTION", "BACKDOOR", "TRAVERSAL", "INJECTION",
    "SENSITIVE DATA DISCLOSURE", "IDOR", "ACCESS CONTROLS",
    "INSUFFICIENT CRYPTOGRAPHY", "FILE DELETION", "CROSS FRAME SCRIPTING",
    "CSV INJECTION", "CONTENT INJECTION", "FILE DOWNLOAD", "RACE CONDITION",
    "COMMAND INJECTION", "NO AUTHORISATION", "INCORRECT AUTHORISATION",
    "TAB NABBING", "CACHE POISONING", "SPOOFING",
}

WPSCAN_ACCESS = {"Unauthenticated", "Subscriber", "Contributor", "Author", "Editor",
                 "Admin", "Custom"}

WF_AUTH = {"none", "subscriber", "contributor", "author", "editor", "shop_manager",
           "administrator"}

# VERIFY.md fixed 9 sections (POC_FORMAT §3-1) - substrings to find, in order.
VERIFY_SECTIONS = [
    "# 직접 확인 가이드",
    "## 이게 무슨 취약점인가요?",
    "## 어떻게 증명하나요?",
    "## 준비 상태",
    "### 재실습 준비",
    "## 방법 A",
    "## 방법 B",
    "어느 코드에서 터지나요?",
    "## 정리",
    "## 기대 결과 요약",
    "## 한 줄 결론",
]

# Leftover template placeholders that must never survive into a finished package.
PLACEHOLDERS = [
    "<Plugin Name>", "<plugin>", "<slug>", "<version>", "<action>", "<ROLE>",
    "<role>", "<login>", "<password>", "<expected marker>", "<file>", "<line>",
    "<타입>", "<함수/엔드포인트>", "<플러그인>", "<버전>", "<취약점 한 줄>",
    "<전제조건>", "<판정 대상>", "<탈취됨>", "<안전>", "RT_X_", "rt_x_seed",
    "rt_x_attack", "rt_bogus_action_zz",  # rt_bogus is fine in poc.py baseline; handled below
    "<표시 이름>", "<enum 에서 그대로>", "<N>", "<점수>",
]
# placeholders that are legitimately allowed in specific files
PLACEHOLDER_ALLOW = {
    "rt_bogus_action_zz": {"poc.py", "helper.php", "submit.md"},   # baseline probe, intentional (submit embeds poc.py)
}

# Template INSTRUCTION text / unfilled-field markers that must never survive into a
# finished package. Added 2026-08-24 after two recurrences where the Wordfence
# "Proof of Concept" field was left as the paste-instruction and the Patchstack
# "How to reproduce" had no curl. The placeholder list above catches <foo> tokens;
# these catch the prose instructions the template hands to the author.
LEFTOVER_TOKENS = [
    "poc.py 내용을 붙여넣는다",
    "POC_FORMAT.md §3-3",           # template comment header
    "POC_FORMAT.md §3-1",           # VERIFY.md template comment header
    "이 주석은 완성본에서 지운다",
    "지우거나 순서를 바꾸지 말고",
    "<one-line summary>",
    "<한 줄 취약점 요약>",
]


def _codeblocks(md):
    """Yield (field_name, value) for each ``` fenced block: first line is the
    field label, the rest is the value."""
    blocks = []
    lines = md.split("\n")
    i = 0
    while i < len(lines):
        if lines[i].strip().startswith("```"):
            j = i + 1
            body = []
            while j < len(lines) and not lines[j].strip().startswith("```"):
                body.append(lines[j])
                j += 1
            if body:
                name = body[0].strip()
                value = "\n".join(body[1:]).strip()
                blocks.append((name, value))
            i = j + 1
        else:
            i += 1
    return blocks


def _section(md, start_marker, end_marker):
    """Return the text between two headers (end exclusive); '' if start missing."""
    s = md.find(start_marker)
    if s < 0:
        return ""
    e = md.find(end_marker, s + len(start_marker)) if end_marker else len(md)
    if e < 0:
        e = len(md)
    return md[s:e]


class Report:
    def __init__(self, pkg):
        self.pkg = pkg
        self.errors = []
        self.warns = []

    def err(self, f, msg):
        self.errors.append((f, msg))

    def warn(self, f, msg):
        self.warns.append((f, msg))


def check_placeholders(rep, fname, text):
    for ph in PLACEHOLDERS:
        if ph in text:
            allow = PLACEHOLDER_ALLOW.get(ph)
            if allow and fname in allow:
                continue
            rep.err(fname, f"leftover template placeholder {ph!r}")
    for tok in LEFTOVER_TOKENS:
        if tok in text:
            rep.err(fname, f"leftover template instruction {tok!r} (fill it / delete the comment)")


def _block_by_prefix(blocks, prefix):
    for name, val in blocks:
        if name.startswith(prefix):
            return val
    return None


def check_poc_present(rep, text):
    """Every venue section must carry an actual PoC, not just prose. This is the
    check that was missing when the Wordfence PoC field kept the paste-instruction
    and the Patchstack 'How to reproduce' had no curl (2026-08-24)."""
    f = "submit.md"
    ps = _section(text, "# A. PATCHSTACK", "# B. WPSCAN")
    wp = _section(text, "# B. WPSCAN", "# C. WORDFENCE")
    wf = _section(text, "# C. WORDFENCE", None)

    # A. Patchstack — "How to reproduce" must carry a remote-attacker HTTP PoC:
    #    a curl request, or (for CSRF) a cross-site auto-submitting <form>.
    htr = _block_by_prefix(_codeblocks(ps), "How to reproduce")
    if htr is None:
        if ps:
            rep.err(f, "Patchstack section has no 'How to reproduce' code block")
    elif "curl " not in htr and "<form" not in htr:
        rep.err(f, "Patchstack 'How to reproduce' has no curl request and no <form> PoC "
                   "(Patchstack requires a remote-attacker HTTP PoC; CSRF may use a <form>)")
    # Patchstack renders Markdown — '# N.' becomes an H1 heading.
    if htr and re.search(r"^# \d", htr, re.MULTILINE):
        rep.warn(f, "Patchstack 'How to reproduce' uses '# N.' step numbering — "
                    "Patchstack renders Markdown, so this becomes an H1 heading. "
                    "Use '**N.**' bold numbering instead.")

    # B. WPScan — "PoC (cURL)" must contain a curl command.
    bpoc = _block_by_prefix(_codeblocks(wp), "PoC (cURL)")
    if bpoc is None:
        if wp:
            rep.err(f, "WPScan section has no 'PoC (cURL)' code block")
    elif "curl " not in bpoc:
        rep.err(f, "WPScan 'PoC (cURL)' block has no curl command")

    # C. Wordfence — "Proof of Concept" must hold real PoC content, not the paste-instruction.
    cpoc = _block_by_prefix(_codeblocks(wf), "Proof of Concept")
    if cpoc is None:
        if wf:
            rep.err(f, "Wordfence section has no 'Proof of Concept' code block")
    elif "poc.py 내용" in cpoc:
        rep.err(f, "Wordfence 'Proof of Concept' still holds the placeholder - "
                   "paste the actual poc.py content")
    elif not any(s in cpoc for s in ("curl ", "<form", "<script", "def ", "#!/", "<?php", "import ")):
        rep.warn(f, "Wordfence 'Proof of Concept' block looks empty / has no code or request")
    elif "Steps to Reproduce" not in cpoc:
        # Two-part Wordfence PoC is the standard (POC_FORMAT §3-3, user directive 2026-09-16 /
        # 2026-09-19): '## Steps to Reproduce' (numbered, doubles as the required video script)
        # + '## Automated PoC Script'. Nudge, not fatal, so already-submitted packages still pass.
        rep.warn(f, "Wordfence 'Proof of Concept' has no '## Steps to Reproduce' section - "
                   "use the two-part format (Steps to Reproduce + Automated PoC Script); "
                   "see templates/poc/submit.md")


def check_submit(rep, text):
    f = "submit.md"
    # section presence + order
    ia = text.find("# A. PATCHSTACK")
    ib = text.find("# B. WPSCAN")
    ic = text.find("# C. WORDFENCE")
    if ia < 0:
        rep.err(f, "missing '# A. PATCHSTACK' section")
    if ib < 0:
        rep.err(f, "missing '# B. WPSCAN' section")
    if ic < 0:
        rep.err(f, "missing '# C. WORDFENCE' section")
    if ia >= 0 and ib >= 0 and ic >= 0 and not (ia < ib < ic):
        rep.err(f, "sections out of order (must be A=PATCHSTACK, B=WPSCAN, C=WORDFENCE)")

    # --- Patchstack section ---
    ps = _section(text, "# A. PATCHSTACK", "# B. WPSCAN")
    if ps:
        fields = dict(_codeblocks(ps))
        if "Vulnerability title" in fields:
            rep.err(f, "Patchstack section has a 'Vulnerability title' form field - "
                       "the live form auto-generates the title; demote to a comment "
                       "(POC_FORMAT §3-3 line 166)")
        pre = fields.get("Pre-requisite", "").strip()
        if pre:
            first = pre.split("(")[0].split("\n")[0].strip()
            if first not in PS_PREREQ:
                if "OUT" in pre or "선택 불가" in pre:
                    rep.warn(f, f"Patchstack Pre-requisite {first!r} is not selectable "
                                "(annotated OUT - ok, verify it's really OUT)")
                else:
                    rep.err(f, f"Patchstack Pre-requisite {first!r} not in "
                               f"{sorted(PS_PREREQ)} (no 'None'; unauth -> 'Unauthenticated')")
        vc = fields.get("OWASP 2021: Vulnerability class", "").strip()
        if vc and vc not in PS_CLASS:
            rep.err(f, f"Patchstack OWASP class {vc!r} not in the 10-value enum "
                       "(format is 'A3: Injection', not 'A03:2021')")
        vt = fields.get("OWASP 2021: Vulnerability type", "").strip()
        if vt and vt not in PS_TYPE:
            hint = " ('Missing Authorization' is NOT a value - use 'Broken Access Control')" \
                if "authoriz" in vt.lower() or "authoris" in vt.lower() else ""
            rep.err(f, f"Patchstack OWASP type {vt!r} not in the 42-value enum{hint}")

    # --- WPScan section ---
    wp = _section(text, "# B. WPSCAN", "# C. WORDFENCE")
    if wp:
        fields = dict(_codeblocks(wp))
        vt = fields.get("Vulnerability type", "").strip()
        if vt and vt not in WPSCAN_TYPE:
            rep.err(f, f"WPScan Vulnerability type {vt!r} not in the enum")
        acc = fields.get("Min Required Access", "").strip()
        if acc and acc.split("\n")[0].strip() not in WPSCAN_ACCESS:
            rep.warn(f, f"WPScan Min Required Access {acc.split(chr(10))[0]!r} not in "
                        f"{sorted(WPSCAN_ACCESS)}")

    # --- Wordfence section ---
    wf = _section(text, "# C. WORDFENCE", None)
    if wf:
        fields = dict(_codeblocks(wf))
        auth = fields.get("Authentication Level Required", "").strip()
        if auth and auth.split("\n")[0].strip() not in WF_AUTH:
            rep.err(f, f"Wordfence Authentication Level {auth.split(chr(10))[0]!r} not in "
                       f"{sorted(WF_AUTH)}")
        impact = fields.get("Impact Statement", "")
        if impact and len(impact) > 200:
            rep.err(f, f"Wordfence Impact Statement is {len(impact)} chars (>200 hard limit)")
        if "Environment / configuration" not in wf:
            rep.warn(f, "Wordfence section missing 'Environment / configuration' (required)")

    # every venue section must carry an actual PoC (curl / form / code), not just prose
    check_poc_present(rep, text)


def check_verify(rep, text):
    f = "VERIFY.md"
    # Only look at header lines (start with '#'); an inline mention of a section
    # name in prose (e.g. "확인 후 `## 정리` 로 되돌린다") must not count.
    header_lines = [(i, ln) for i, ln in enumerate(text.split("\n"))
                    if ln.lstrip().startswith("#")]
    last = -1
    for sec in VERIFY_SECTIONS:
        found_at = None
        for i, ln in header_lines:
            if sec in ln:
                found_at = i
                break
        if found_at is None:
            rep.err(f, f"missing fixed section: {sec!r}")
        elif found_at < last:
            rep.warn(f, f"section {sec!r} appears out of order")
        else:
            last = found_at
    if "로컬" not in text[:400]:
        rep.warn(f, "missing the 'local lab only' warning near the top")


def check_helper(rep, text):
    f = "helper.php"
    if not re.search(r"rt_[\w-]+_verify", text):
        rep.err(f, "no '?rt_<slug>_verify=1' button page found (mu-plugin button page required)")
    if "manage_options" not in text:
        rep.warn(f, "no manage_options gate on the helper page")
    if "🔴" not in text and "&#x1F534;" not in text:
        rep.warn(f, "no 🔴/🟢 status indicator found (status page expected)")


def check_pocpy(rep, text):
    f = "poc.py"
    if "LOCAL LAB ONLY" not in text and "local lab only" not in text.lower():
        rep.warn(f, "missing 'LOCAL LAB ONLY' warning in the docstring")
    if "argparse" not in text:
        rep.warn(f, "no argparse (self-contained script should take --url etc.)")


def check_package(pkg):
    rep = Report(pkg)
    files = {
        "submit.md": os.path.join(pkg, "submit.md"),
        "VERIFY.md": os.path.join(pkg, "VERIFY.md"),
        "helper.php": os.path.join(pkg, "helper.php"),
        "poc.py": os.path.join(pkg, "poc.py"),
    }
    texts = {}
    for name, path in files.items():
        if not os.path.isfile(path):
            rep.err(name, "file missing from package")
            continue
        with open(path, encoding="utf-8") as fh:
            texts[name] = fh.read()

    for name, text in texts.items():
        check_placeholders(rep, name, text)
    if "submit.md" in texts:
        check_submit(rep, texts["submit.md"])
    if "VERIFY.md" in texts:
        check_verify(rep, texts["VERIFY.md"])
    if "helper.php" in texts:
        check_helper(rep, texts["helper.php"])
    if "poc.py" in texts:
        check_pocpy(rep, texts["poc.py"])
    return rep


def main():
    ap = argparse.ArgumentParser(description="Lint PoC packages against POC_FORMAT.md")
    ap.add_argument("packages", nargs="*", help="poc/ package dir(s)")
    ap.add_argument("--all", action="store_true", help="check every poc/wp_* package")
    ap.add_argument("--strict", action="store_true", help="treat warnings as failures")
    args = ap.parse_args()

    pkgs = list(args.packages)
    if args.all:
        root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "poc")
        if os.path.isdir(root):
            pkgs += sorted(os.path.join(root, d) for d in os.listdir(root)
                           if d.startswith("wp_") and os.path.isdir(os.path.join(root, d)))
    if not pkgs:
        ap.error("give a package dir or --all")

    total_err = total_warn = 0
    bad_pkgs = 0
    for pkg in pkgs:
        rep = check_package(pkg)
        total_err += len(rep.errors)
        total_warn += len(rep.warns)
        name = os.path.basename(pkg.rstrip("/\\"))
        if rep.errors or rep.warns:
            print(f"\n{name}")
            for fn, m in rep.errors:
                print(f"  ERROR  [{fn}] {m}")
            for fn, m in rep.warns:
                print(f"  WARN   [{fn}] {m}")
        else:
            print(f"\n{name}\n  OK")
        if rep.errors or (args.strict and rep.warns):
            bad_pkgs += 1

    print(f"\n{'='*60}")
    print(f"{len(pkgs)} package(s): {total_err} error(s), {total_warn} warning(s), "
          f"{bad_pkgs} failing")
    return 1 if bad_pkgs else 0


if __name__ == "__main__":
    sys.exit(main())
