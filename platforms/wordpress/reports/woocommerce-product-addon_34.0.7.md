# Vulnerability Scan Report — `woocommerce-product-addon` v34.0.7

- Generated: 2026-07-23 07:40:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4f5a0f86a689c424746755120f26ee79e3ef9e420f2dfd2ce4839c1a3c8e1a23`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `classes/form.class.php:223` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/form.class.php
+++ b/classes/form.class.php
@@ -223 +223 @@
+// FIX: esc_html( $field_html )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'nmforms_input_html', $field_html, $meta, $default_value );
```

### 🟢 LFI — `src/Files/Handler.php:191` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file_path_to_read)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/src/Files/Handler.php
+++ b/src/Files/Handler.php
@@ -191 +191 @@
+// FIX: use an allowlist; validate_file($temp_file) and restrict to a known base dir
 $temp_file = fopen( $file_path_to_read, 'rb' );
```

### 🟢 XSS — `src/Files/Handler.php:379` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/src/Files/Handler.php
+++ b/src/Files/Handler.php
@@ -379 +379 @@
+// FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
 die( UploadErrors::get_message_response( $error ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/admin.class.php:81` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ppom_search_products`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax search_products() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/admin.class.php:82` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ppom_search_variations`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax search_variations() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woocommerce-product-addon
Version:         34.0.7
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      echo apply_filters( 'nmforms_input_html', $field_html, $meta, $default_value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
