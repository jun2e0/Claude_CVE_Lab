# Vulnerability Scan Report — `woo-order-export-lite` v4.1.0

- Generated: 2026-07-27 05:44:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0d5017b76096b6bbcc3e7a9a0f0ff398db8900b0f51ab792301c917ba763fc44`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 10 |

## Findings (candidates / confirmed)

### 🟢 LFI — `classes/core/class-wc-order-export-engine.php:194` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $fname/$settings)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/classes/core/class-wc-order-export-engine.php
+++ b/classes/core/class-wc-order-export-engine.php
@@ -194 +194 @@
+// FIX: use an allowlist; validate_file($format) and restrict to a known base dir
 include_once dirname( dirname( __FILE__ ) ) . "/formats/class-woe-formatter-$format.php";
```

### 🟢 SQLI — `classes/core/class-wc-order-export-engine.php:302` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $order_ids/$settings)]: taint reaches wpdb->get_col

**Suggested fix (diff):**

```diff
--- a/classes/core/class-wc-order-export-engine.php
+++ b/classes/core/class-wc-order-export-engine.php
@@ -302 +302 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $options['include_products'] )   /* never interpolate raw */
 $options['include_products'] = $wpdb->get_col( WC_Order_Export_Data_Extractor::sql_get_product_ids( $settings ) );
```

### 🟢 SQLI — `classes/core/class-wc-order-export-engine.php:308` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $order_ids/$settings)]: taint reaches wpdb->get_col

**Suggested fix (diff):**

```diff
--- a/classes/core/class-wc-order-export-engine.php
+++ b/classes/core/class-wc-order-export-engine.php
@@ -308 +308 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $options['include_products'] )   /* never interpolate raw */
 $options['include_products'] = $wpdb->get_col( WC_Order_Export_Data_Extractor::sql_get_product_ids( $settings ) );
```

### 🟢 RCE — `classes/core/class-wc-order-export-engine.php:395` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `eval`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $settings)]: taint reaches eval

**Suggested fix (diff):**

```diff
--- a/classes/core/class-wc-order-export-engine.php
+++ b/classes/core/class-wc-order-export-engine.php
@@ -395 +395 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 $result = eval( $settings['custom_php_code'] );
```

### 🟢 SQLI — `classes/core/class-wc-order-export-engine.php:531` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $settings)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/classes/core/class-wc-order-export-engine.php
+++ b/classes/core/class-wc-order-export-engine.php
@@ -531 +531 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 return $wpdb->get_var( str_replace( 'orders.ID AS order_id', 'COUNT(orders.ID) AS order_count', $sql ) );
```

### 🟢 SQLI — `classes/core/class-wc-order-export-engine.php:552` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $settings)]: taint reaches wpdb->get_col

**Suggested fix (diff):**

```diff
--- a/classes/core/class-wc-order-export-engine.php
+++ b/classes/core/class-wc-order-export-engine.php
@@ -552 +552 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $order_ids )   /* never interpolate raw */
 $order_ids = apply_filters( "woe_get_order_ids", $wpdb->get_col( $sql ) );
```

### 🟢 SQLI — `classes/core/class-wc-order-export-engine.php:570` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $settings)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/classes/core/class-wc-order-export-engine.php
+++ b/classes/core/class-wc-order-export-engine.php
@@ -570 +570 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 'total' => $wpdb->get_var( str_replace( 'orders.ID AS order_id', 'COUNT(orders.ID) AS order_count', $sql ) ),
```

### 🟢 SQLI — `classes/core/class-wc-order-export-engine.php:663` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $settings)]: taint reaches wpdb->get_col

**Suggested fix (diff):**

```diff
--- a/classes/core/class-wc-order-export-engine.php
+++ b/classes/core/class-wc-order-export-engine.php
@@ -663 +663 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $order_ids )   /* never interpolate raw */
 $order_ids = apply_filters( "woe_get_order_ids", $wpdb->get_col( $sql ) );
```

### 🟢 SQLI — `classes/core/trait-woe-core-extractor.php:282` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $settings)]: taint reaches wpdb->get_col

**Suggested fix (diff):**

```diff
--- a/classes/core/trait-woe-core-extractor.php
+++ b/classes/core/trait-woe-core-extractor.php
@@ -282 +282 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $settings['products'] )   /* never interpolate raw */
 $settings['products'] = $wpdb->get_col( $sql );
```

### 🟢 SQLI — `classes/core/trait-woe-core-extractor.php:298` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $settings)]: taint reaches wpdb->get_col

**Suggested fix (diff):**

```diff
--- a/classes/core/trait-woe-core-extractor.php
+++ b/classes/core/trait-woe-core-extractor.php
@@ -298 +298 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $settings['products'] )   /* never interpolate raw */
 $settings['products'] = $wpdb->get_col( $sql );
```

---

```
======================================
Round Summary

Target:          woo-order-export-lite
Version:         4.1.0
Finding:         lfi via include/require
Status:          likely_true_positive_dataflow
Candidates:      10  FalsePositives(x-verified): 0
Root Cause:      include_once dirname( dirname( __FILE__ ) ) . "/formats/class-woe-formatter-$for
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
