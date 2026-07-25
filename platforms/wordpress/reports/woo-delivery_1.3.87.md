# Vulnerability Scan Report — `woo-delivery` v1.3.87

- Generated: 2026-07-25 12:28:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e6b05f85d0fb79a6f203743d8d9afa7949b71d89ea70de1035e213297e0709e1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 12 |

## Findings (candidates / confirmed)

### 🟢 XSS — `admin/class-coderockz-woo-delivery-admin.php:611` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-coderockz-woo-delivery-admin.php
+++ b/admin/class-coderockz-woo-delivery-admin.php
@@ -611 +611 @@
+// FIX: esc_html( $delivery_date_field_label )   /* or esc_attr / wp_kses_post depending on context */
 echo __($delivery_date_field_label, "woo-delivery").": " . $delivery_date;
```

### 🟢 XSS — `admin/class-coderockz-woo-delivery-admin.php:619` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-coderockz-woo-delivery-admin.php
+++ b/admin/class-coderockz-woo-delivery-admin.php
@@ -619 +619 @@
+// FIX: esc_html( $pickup_date_field_label )   /* or esc_attr / wp_kses_post depending on context */
 echo __($pickup_date_field_label, "woo-delivery").": " . $pickup_date;
```

### 🟢 XSS — `admin/class-coderockz-woo-delivery-admin.php:630` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-coderockz-woo-delivery-admin.php
+++ b/admin/class-coderockz-woo-delivery-admin.php
@@ -630 +630 @@
+// FIX: esc_html( $delivery_time_field_label )   /* or esc_attr / wp_kses_post depending on context */
 echo __($delivery_time_field_label, "woo-delivery").": " . $time_value;
```

### 🟢 XSS — `admin/class-coderockz-woo-delivery-admin.php:642` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-coderockz-woo-delivery-admin.php
+++ b/admin/class-coderockz-woo-delivery-admin.php
@@ -642 +642 @@
+// FIX: esc_html( $pickup_time_field_label )   /* or esc_attr / wp_kses_post depending on context */
 echo __($pickup_time_field_label, "woo-delivery").": " . $pickup_time_value;
```

### 🟢 XSS — `admin/class-coderockz-woo-delivery-admin.php:803` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-coderockz-woo-delivery-admin.php
+++ b/admin/class-coderockz-woo-delivery-admin.php
@@ -803 +803 @@
+// FIX: esc_html( $delivery_date_field_label )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p><strong>'.__($delivery_date_field_label, "woo-delivery").':</strong> ' . $delivery_date . '</p>';
```

### 🟢 XSS — `admin/class-coderockz-woo-delivery-admin.php:816` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-coderockz-woo-delivery-admin.php
+++ b/admin/class-coderockz-woo-delivery-admin.php
@@ -816 +816 @@
+// FIX: esc_html( $pickup_date_field_label )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p><strong>'.__($pickup_date_field_label, "woo-delivery").':</strong> ' . $pickup_date . '</p>';
```

### 🟢 XSS — `admin/class-coderockz-woo-delivery-admin.php:836` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-coderockz-woo-delivery-admin.php
+++ b/admin/class-coderockz-woo-delivery-admin.php
@@ -836 +836 @@
+// FIX: esc_html( $delivery_time_field_label )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p><strong>'.__($delivery_time_field_label, "woo-delivery").':</strong> ' . date($time_format, strtotime($minutes[0])) . ' - ' . date($time_format, strtotime($minutes[1])) . '</p>';
```

### 🟢 XSS — `admin/class-coderockz-woo-delivery-admin.php:855` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-coderockz-woo-delivery-admin.php
+++ b/admin/class-coderockz-woo-delivery-admin.php
@@ -855 +855 @@
+// FIX: esc_html( $pickup_time_field_label )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p><strong>'.__($pickup_time_field_label, "woo-delivery").':</strong> ' . date($pickup_time_format, strtotime($pickup_minutes[0])) . ' - ' . date($pickup_time_format, strtotime($pickup_minutes[1])) . '</p>';
```

### 🟢 XSS — `admin/class-coderockz-woo-delivery-admin.php:1144` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-coderockz-woo-delivery-admin.php
+++ b/admin/class-coderockz-woo-delivery-admin.php
@@ -1144 +1144 @@
+// FIX: esc_html( $meta_box )   /* or esc_attr / wp_kses_post depending on context */
 echo $meta_box;
```

### 🟢 XSS — `public/class-coderockz-woo-delivery-public.php:1369` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/public/class-coderockz-woo-delivery-public.php
+++ b/public/class-coderockz-woo-delivery-public.php
@@ -1369 +1369 @@
+// FIX: esc_html( $my_account_column )   /* or esc_attr / wp_kses_post depending on context */
 echo $my_account_column;
```

### 🟢 XSS — `public/class-coderockz-woo-delivery-public.php:1690` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/public/class-coderockz-woo-delivery-public.php
+++ b/public/class-coderockz-woo-delivery-public.php
@@ -1690 +1690 @@
+// FIX: esc_html( $column )   /* or esc_attr / wp_kses_post depending on context */
 echo $column;
```

### 🟢 XSS — `public/class-coderockz-woo-delivery-public.php:1807` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/public/class-coderockz-woo-delivery-public.php
+++ b/public/class-coderockz-woo-delivery-public.php
@@ -1807 +1807 @@
+// FIX: esc_html( $column )   /* or esc_attr / wp_kses_post depending on context */
 echo $column;
```

---

```
======================================
Round Summary

Target:          woo-delivery
Version:         1.3.87
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      12  FalsePositives(x-verified): 0
Root Cause:      echo __($delivery_date_field_label, "woo-delivery").": " . $delivery_date;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
