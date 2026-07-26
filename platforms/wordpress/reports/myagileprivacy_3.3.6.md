# Vulnerability Scan Report — `myagileprivacy` v3.3.6

- Generated: 2026-07-26 05:52:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a3bf984f0e3d4e2e4ab20ff4ded6c279c0334485910fae442a90638589d3f209`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/my-agile-privacy-class.php:4449` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $log)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/my-agile-privacy-class.php
+++ b/includes/my-agile-privacy-class.php
@@ -4449 +4449 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 $data = print_r($log, true);
```

### 🟢 PATH_TRAVERSAL — `includes/my-agile-privacy-class.php:4456` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $log)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/my-agile-privacy-class.php
+++ b/includes/my-agile-privacy-class.php
@@ -4456 +4456 @@
+// FIX: sanitize_file_name( basename( $filePath ) ) + base-dir containment check
 file_put_contents( $filePath, $string, FILE_APPEND );
```

### 🔵 LFI — `admin/my-agile-privacy-admin.php:1984` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/my-agile-privacy-admin.php
+++ b/admin/my-agile-privacy-admin.php
@@ -1984 +1984 @@
+			// FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
 			$file_content = file_get_contents( $_FILES['the_imported_file']['tmp_name'] );
```

---

```
======================================
Round Summary

Target:          myagileprivacy
Version:         3.3.6
Finding:         xss via print_r
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $data = print_r($log, true);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
