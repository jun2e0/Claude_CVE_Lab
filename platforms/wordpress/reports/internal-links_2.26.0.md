# Vulnerability Scan Report — `internal-links` v2.26.0

- Generated: 2026-07-29 06:52:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dce46cdf1ff21645f539da64144dcfcc2a5d636fba05ffc59fea35117f68238a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 LFI — `helper/ajax.php:371` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/helper/ajax.php
+++ b/helper/ajax.php
@@ -371 +371 @@
+// FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
 $file_content = file_get_contents($file_upload['file']);
```

## Cross-verified false positives

### ⚫ XSS — `helper/ajax.php:575` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/helper/ajax.php
+++ b/helper/ajax.php
@@ -575 +575 @@
+// FIX: esc_html( $html_chunk )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($html_chunk);
```

### ⚫ FILE_UPLOAD — `helper/ajax.php:362` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/helper/ajax.php
+++ b/helper/ajax.php
@@ -362 +362 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$file_upload = wp_handle_upload($uploaded_file, $upload_overrides);
```

---

```
======================================
Round Summary

Target:          internal-links
Version:         2.26.0
Finding:         lfi via file_get_contents
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      $file_content = file_get_contents($file_upload['file']);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
