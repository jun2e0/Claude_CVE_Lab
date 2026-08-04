# Vulnerability Scan Report — `pepro-ultimate-invoice` v2.2.6

- Generated: 2026-08-04 05:25:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `040a514fca9d57a1b3bf5e3ecb9afac31786c580bd1c78b4a0e83f3a9d55390d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 10 |

## Findings (candidates / confirmed)

### 🔵 XSS — `pepro-ultimate-invoice.php:1230` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/pepro-ultimate-invoice.php
+++ b/pepro-ultimate-invoice.php
@@ -1230 +1230 @@
+      // FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
       echo      "<script>var CURRENT_ORDER_MAIL = []; CURRENT_ORDER_MAIL['$id'] = '$email';</script>";
```

### 🔵 OPTIONS_WRITE — `pepro-ultimate-invoice.php:2198` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/pepro-ultimate-invoice.php
+++ b/pepro-ultimate-invoice.php
@@ -2198 +2198 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option("puiw_color_swatches", $lparam);
```

## Cross-verified false positives

### ⚫ XSS — `pepro-ultimate-invoice.php:449` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pepro-ultimate-invoice.php
+++ b/pepro-ultimate-invoice.php
@@ -449 +449 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         die($this->print->create_pdf((int) trim(sanitize_text_field($_GET["invoice-pdf"])), $force_download, "I", false));
```

### ⚫ XSS — `pepro-ultimate-invoice.php:449` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pepro-ultimate-invoice.php
+++ b/pepro-ultimate-invoice.php
@@ -449 +449 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         die($this->print->create_pdf((int) trim(sanitize_text_field($_GET["invoice-pdf"])), $force_download, "I", false));
```

### ⚫ XSS — `pepro-ultimate-invoice.php:454` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pepro-ultimate-invoice.php
+++ b/pepro-ultimate-invoice.php
@@ -454 +454 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         die($this->print->create_pdf((int) trim(sanitize_text_field($_GET["invoice-pos"])), $force_download, "I", false, true));
```

### ⚫ XSS — `pepro-ultimate-invoice.php:454` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pepro-ultimate-invoice.php
+++ b/pepro-ultimate-invoice.php
@@ -454 +454 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         die($this->print->create_pdf((int) trim(sanitize_text_field($_GET["invoice-pos"])), $force_download, "I", false, true));
```

### ⚫ XSS — `pepro-ultimate-invoice.php:459` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pepro-ultimate-invoice.php
+++ b/pepro-ultimate-invoice.php
@@ -459 +459 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         die($this->print->create_slips((int) trim(sanitize_text_field($_GET["invoice-slips"]))));
```

### ⚫ XSS — `pepro-ultimate-invoice.php:459` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pepro-ultimate-invoice.php
+++ b/pepro-ultimate-invoice.php
@@ -459 +459 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         die($this->print->create_slips((int) trim(sanitize_text_field($_GET["invoice-slips"]))));
```

### ⚫ XSS — `pepro-ultimate-invoice.php:463` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pepro-ultimate-invoice.php
+++ b/pepro-ultimate-invoice.php
@@ -463 +463 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         die($this->print->create_slips_pdf((int) trim(sanitize_text_field($_GET["invoice-slips-pdf"])), $force_download));
```

### ⚫ XSS — `pepro-ultimate-invoice.php:463` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pepro-ultimate-invoice.php
+++ b/pepro-ultimate-invoice.php
@@ -463 +463 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         die($this->print->create_slips_pdf((int) trim(sanitize_text_field($_GET["invoice-slips-pdf"])), $force_download));
```

### ⚫ XSS — `pepro-ultimate-invoice.php:466` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pepro-ultimate-invoice.php
+++ b/pepro-ultimate-invoice.php
@@ -466 +466 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         die($this->print->create_inventory((int) trim(sanitize_text_field($_GET["invoice-inventory"]))));
```

### ⚫ XSS — `pepro-ultimate-invoice.php:466` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pepro-ultimate-invoice.php
+++ b/pepro-ultimate-invoice.php
@@ -466 +466 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         die($this->print->create_inventory((int) trim(sanitize_text_field($_GET["invoice-inventory"]))));
```

---

```
======================================
Round Summary

Target:          pepro-ultimate-invoice
Version:         2.2.6
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 10
Root Cause:      echo      "<script>var CURRENT_ORDER_MAIL = []; CURRENT_ORDER_MAIL['$id'] = '$em
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
