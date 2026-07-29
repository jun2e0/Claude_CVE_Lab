# Vulnerability Scan Report — `mollie-payments-for-woocommerce` v8.1.9

- Generated: 2026-07-29 05:01:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fa44b990226ba2b6a11c81678274b4e1c87f9f86dd6bb585eabdc73cb52f1f86`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 3 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `src/Settings/Settings.php:547` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/src/Settings/Settings.php
+++ b/src/Settings/Settings.php
@@ -547 +547 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             $movefile = wp_handle_upload($file, $upload_overrides);
```

### 🟢 RCE — `lib/payment-gateway/src/PaymentGateway.php:293` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/lib/payment-gateway/src/PaymentGateway.php
+++ b/lib/payment-gateway/src/PaymentGateway.php
@@ -293 +293 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $field['sanitize_callback'] ) + allowlist
 return call_user_func($field['sanitize_callback'], $value);
```

### 🟢 LFI — `src/Settings/Settings.php:554` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Settings/Settings.php
+++ b/src/Settings/Settings.php
@@ -554 +554 @@
+// FIX: use an allowlist; validate_file($svgContent) and restrict to a known base dir
 $svgContent = file_get_contents($movefile['file']);
```

### 🟢 PATH_TRAVERSAL — `src/Settings/Settings.php:562` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/src/Settings/Settings.php
+++ b/src/Settings/Settings.php
@@ -562 +562 @@
+// FIX: sanitize_file_name( basename( $movefile['file'] ) ) + base-dir containment check
 file_put_contents($movefile['file'], $sanitized);
```

---

```
======================================
Round Summary

Target:          mollie-payments-for-woocommerce
Version:         8.1.9
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $movefile = wp_handle_upload($file, $upload_overrides);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
