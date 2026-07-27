# Vulnerability Scan Report — `woocommerce-and-1centerprise-data-exchange` v0.10.0

- Generated: 2026-07-27 10:19:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `504cd6eacb85f04812ddc43200cda7bf9deec92fd34046e8730f2074b0d91507`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟢 HEADER_INJECTION — `exchange.php:113` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/exchange.php
+++ b/exchange.php
@@ -113 +113 @@
+// FIX: strip CR/LF and sanitize before header( $content_type )
 header("Content-Type: $content_type; charset=" . WC1C_XML_CHARSET);
```

### 🟢 PATH_TRAVERSAL — `exchange.php:168` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `scandir`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $path_dir)]: taint reaches scandir

**Suggested fix (diff):**

```diff
--- a/exchange.php
+++ b/exchange.php
@@ -168 +168 @@
+// FIX: sanitize_file_name( basename( $files ) ) + base-dir containment check
 $files = array_diff(scandir($path_dir), array('.', '..'));
```

## Cross-verified false positives

### ⚫ LFI — `exchange.php:307` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [interprocedural (param $filename/$type)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/exchange.php
+++ b/exchange.php
@@ -307 +307 @@
+    // FIX: use an allowlist; validate_file($input_file) and restrict to a known base dir
     $input_file = fopen("php://input", 'r'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
```

### ⚫ XSS — `exchange.php:402` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $type)]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/exchange.php
+++ b/exchange.php
@@ -402 +402 @@
+// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 if ($type == 'catalog') exit("progress");
```

### ⚫ LFI — `exchange.php:484` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $filename/$type)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/exchange.php
+++ b/exchange.php
@@ -484 +484 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($path, 'r') or wc1c_error(sprintf("Failed to open file %s", $filename)); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
```

---

```
======================================
Round Summary

Target:          woocommerce-and-1centerprise-data-exchange
Version:         0.10.0
Finding:         header_injection via header
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 3
Root Cause:      header("Content-Type: $content_type; charset=" . WC1C_XML_CHARSET);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
