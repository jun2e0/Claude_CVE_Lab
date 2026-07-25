# Vulnerability Scan Report — `stifli-flex-mcp` v3.4.2

- Generated: 2026-07-25 05:09:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `813435ff2ac93a30a2828d63d60d955473f872b2a2ffcb202f1c3d7551b4dccd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `stifli-flex-mcp.php:65` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $message); second-order stored->read]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/stifli-flex-mcp.php
+++ b/stifli-flex-mcp.php
@@ -65 +65 @@
+// FIX: sanitize_file_name( basename( $log_file ) ) + base-dir containment check
 file_put_contents($log_file, $log_entry, FILE_APPEND | LOCK_EX);
```

## Cross-verified false positives

### ⚫ XSS — `oauth/class-oauth-server.php:430` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/oauth/class-oauth-server.php
+++ b/oauth/class-oauth-server.php
@@ -430 +430 @@
+		// FIX: esc_html( $redirect_uri )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="redirect_uri" value="<?php echo esc_attr( $redirect_uri ); ?>">
```

---

```
======================================
Round Summary

Target:          stifli-flex-mcp
Version:         3.4.2
Finding:         path_traversal via file_put_contents
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      file_put_contents($log_file, $log_entry, FILE_APPEND | LOCK_EX);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
