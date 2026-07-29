# Vulnerability Scan Report — `media-hygiene` v6.0.0

- Generated: 2026-07-29 07:27:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c072b22e366a277c3499f0b3f5e0f125c83612fb9bb5571a1f1a968d92b8bcdc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `includes/wmh-download-unused-media.php:110` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/wmh-download-unused-media.php
+++ b/includes/wmh-download-unused-media.php
@@ -110 +110 @@
+// FIX: use an allowlist; validate_file($checked_file_path) and restrict to a known base dir
 readfile($checked_file_path);
```

## Cross-verified false positives

### ⚫ SSRF — `includes/wmh-plugin-feedback.php:77` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/wmh-plugin-feedback.php
+++ b/includes/wmh-plugin-feedback.php
@@ -77 +77 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post(WMH_FEEDBACK_ENDPOINT, array(
```

---

```
======================================
Round Summary

Target:          media-hygiene
Version:         6.0.0
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      readfile($checked_file_path);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
