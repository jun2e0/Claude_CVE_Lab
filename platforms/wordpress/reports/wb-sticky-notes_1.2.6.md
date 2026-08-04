# Vulnerability Scan Report — `wb-sticky-notes` v1.2.6

- Generated: 2026-08-04 06:27:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d5e089cac499bce63da4f2cf36bef69982d1bbed5bdf570886df4ecf37907759`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ SSRF — `admin/classes/class-wb-sticky-notes-feedback.php:161` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-wb-sticky-notes-feedback.php
+++ b/admin/classes/class-wb-sticky-notes-feedback.php
@@ -161 +161 @@
+// FIX: wp_http_validate_url( $resp ) + host allowlist before the request
 $resp = wp_remote_post('https://feedback.webbuilder143.com/wp-json/feedback/v1', array(
```

---

```
======================================
Round Summary

Target:          wb-sticky-notes
Version:         1.2.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
