# Vulnerability Scan Report — `woo-epos-now-integration` v4.11.1

- Generated: 2026-09-12 11:22:27Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f620733f71084e809f62c91588b686f6dbca1e45b39ffc1394a778e697ae9b84`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `inc/wc-products.php:229` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/inc/wc-products.php
+++ b/inc/wc-products.php
@@ -229 +229 @@
+    // FIX: use an allowlist; validate_file($query_params['include']) and restrict to a known base dir
     if(isset($query_params['include'])){
```

### 🟠 LFI — `inc/wc-products.php:230` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/inc/wc-products.php
+++ b/inc/wc-products.php
@@ -230 +230 @@
+        // FIX: use an allowlist; validate_file($variation_ids) and restrict to a known base dir
         $variation_ids = explode(',', $query_params['include']);
```

### 🟢 XSS — `inc/debug.php:22` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $str)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/inc/debug.php
+++ b/inc/debug.php
@@ -22 +22 @@
+// FIX: esc_html( $str )   /* or esc_attr / wp_kses_post depending on context */
 $str = print_r( $str, true );
```

### 🟢 PATH_TRAVERSAL — `inc/wc-stock.php:69` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $content)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/inc/wc-stock.php
+++ b/inc/wc-stock.php
@@ -69 +69 @@
+// FIX: sanitize_file_name( basename( $result ) ) + base-dir containment check
 $result = file_put_contents($uploads_dir.'/sew_stock.json', $content);
```

### ⚪ LFI — `inc/wc-stock.php:106` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/wc-stock.php
+++ b/inc/wc-stock.php
@@ -106 +106 @@
+	// FIX: use an allowlist; validate_file($stock_raw) and restrict to a known base dir
 	$stock_raw = file_get_contents($uploads_dir.'/sew_stock.json');
```

### ⚪ LFI — `inc/wc-stock.php:238` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/wc-stock.php
+++ b/inc/wc-stock.php
@@ -238 +238 @@
+	// FIX: use an allowlist; validate_file($stock_raw) and restrict to a known base dir
 	$stock_raw = file_get_contents($uploads_dir.'/sew_stock.json');
```

---

```
======================================
Round Summary

Target:          woo-epos-now-integration
Version:         4.11.1
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      if(isset($query_params['include'])){
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
