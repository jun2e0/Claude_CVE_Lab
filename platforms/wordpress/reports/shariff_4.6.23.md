# Vulnerability Scan Report — `shariff` v4.6.23

- Generated: 2026-12-09 10:55:16Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9a271fac4fb99682e7e6d6ca966de36c4945b2cb457fc29f41cd7111b466c96c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🔶 RCE — `includes/sanitization.php:22` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from UNSLASHED-REQUEST in strip_hackers - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `shariff.php:483` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). axis ssrf: REST-PARAM reaches an unvalidated wp_remote_* (no validation) from REST-PARAM in shariff3uu_share_counts, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          shariff
Version:         4.6.23
Finding:         rce via callable injection
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      $input = preg_replace_callback('/\\\\x([0-9a-fA-F]{2})/', function($m) { return 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
