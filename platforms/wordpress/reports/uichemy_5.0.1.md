# Vulnerability Scan Report — `uichemy` v5.0.1

- Generated: 2026-07-27 06:17:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `69a8509d67bb016824aac6023a25b833740856c38f5ac6636dac9fc2598a6d32`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `includes/admin/class-uich-api.php:2298` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-uich-api.php
+++ b/includes/admin/class-uich-api.php
@@ -2298 +2298 @@
+// FIX: json_decode($tpgb_plugin) OR unserialize($tpgb_plugin, ['allowed_classes' => false])
 $tpgb_plugin = unserialize(wp_remote_retrieve_body($response));
```

### 🟢 FILE_UPLOAD — `includes/admin/class-uich-atomic-imgs.php:168` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `download_url`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $url)]: taint reaches download_url

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-uich-atomic-imgs.php
+++ b/includes/admin/class-uich-atomic-imgs.php
@@ -168 +168 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $tmp = download_url($url);
```

## Cross-verified false positives

### ⚫ SSRF — `includes/admin/class-uich-api.php:2284` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-uich-api.php
+++ b/includes/admin/class-uich-api.php
@@ -2284 +2284 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post('http://api.wordpress.org/plugins/info/1.0/',
```

---

```
======================================
Round Summary

Target:          uichemy
Version:         5.0.1
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $tpgb_plugin = unserialize(wp_remote_retrieve_body($response));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
