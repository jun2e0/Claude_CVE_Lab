# Vulnerability Scan Report — `woo-vietnam-checkout` v2.1.6

- Generated: 2026-08-12 02:20:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `350667fdd87ecdf5156d6a821958b4fa0319c7828ef7599e8fad69a453cb64c2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/admin-order-functions.php:166` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin-order-functions.php
+++ b/includes/admin-order-functions.php
@@ -166 +166 @@
+                                // FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
                                 value="<?php echo $k; ?>" <?php selected($k, $devvnbillingState); ?>><?php echo $v; ?></option>
```

## Cross-verified false positives

### ⚫ XSS — `includes/admin-order-functions.php:62` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-order-functions.php
+++ b/includes/admin-order-functions.php
@@ -62 +62 @@
+            // FIX: esc_html( $from )   /* or esc_attr / wp_kses_post depending on context */
             <input type="text" name="devvnDateFrom" placeholder="Từ ngày" value="<?php echo esc_attr($from); ?>"/>
```

### ⚫ XSS — `includes/admin-order-functions.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-order-functions.php
+++ b/includes/admin-order-functions.php
@@ -63 +63 @@
+            // FIX: esc_html( $to )   /* or esc_attr / wp_kses_post depending on context */
             <input type="text" name="devvnDateTo" placeholder="Đến ngày" value="<?php echo esc_attr($to); ?>"/>
```

### ⚫ XSS — `includes/admin-order-functions.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-order-functions.php
+++ b/includes/admin-order-functions.php
@@ -72 +72 @@
+                        // FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
                         <option value="<?php echo esc_attr($k);?>" <?php selected($k, $devvnbillingState);?>><?php echo $v;?></option>
```

### ⚫ XSS — `includes/admin-order-functions.php:155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-order-functions.php
+++ b/includes/admin-order-functions.php
@@ -155 +155 @@
+                // FIX: esc_html( $from )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" name="devvnDateFrom" placeholder="Từ ngày" value="<?php echo esc_attr($from); ?>"/>
```

### ⚫ XSS — `includes/admin-order-functions.php:156` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-order-functions.php
+++ b/includes/admin-order-functions.php
@@ -156 +156 @@
+                // FIX: esc_html( $to )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" name="devvnDateTo" placeholder="Đến ngày" value="<?php echo esc_attr($to); ?>"/>
```

---

```
======================================
Round Summary

Target:          woo-vietnam-checkout
Version:         2.1.6
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 5
Root Cause:      value="<?php echo $k; ?>" <?php selected($k, $devvnbillingState); ?>><?php echo 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
