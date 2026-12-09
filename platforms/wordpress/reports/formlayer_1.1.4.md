# Vulnerability Scan Report — `formlayer` v1.1.4

- Generated: 2026-12-09 10:55:26Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `be41bcb7f9a1024b2d79baf8ba61832ffb83d7452caabbf1c4636b93108873b4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 FILE_UPLOAD — `main/ajax.php:233` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/main/ajax.php
+++ b/main/ajax.php
@@ -233 +233 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $movefile        = wp_handle_upload($uploadedfile, $upload_overrides);
```

## Cross-verified false positives

### ⚫ SSRF — `main/ajax.php:144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/main/ajax.php
+++ b/main/ajax.php
@@ -144 +144 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($verify_url, [
```

---

```
======================================
Round Summary

Target:          formlayer
Version:         1.1.4
Finding:         file_upload via rt-wp-file-upload
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      $movefile        = wp_handle_upload($uploadedfile, $upload_overrides);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
