# Vulnerability Scan Report — `woocommerce-advanced-free-shipping` v1.1.7.1

- Generated: 2026-08-12 02:24:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `26ba05be35668fbc6b4d8e900e901c4297f5642bfbb775f3aa1fad59c1db6cd3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 XSS — `libraries/wp-conditions/admin-functions.php:73` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $args)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/libraries/wp-conditions/admin-functions.php
+++ b/libraries/wp-conditions/admin-functions.php
@@ -73 +73 @@
+					// FIX: esc_html( $args['type'] )   /* or esc_attr / wp_kses_post depending on context */
 					type="<?php echo $args['type']; ?>"
```

### 🔶 XSS — `includes/admin/views/conditions-table.php:62` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=_wafs_shipping_method_conditions)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `libraries/wp-conditions/admin-functions.php:74` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/libraries/wp-conditions/admin-functions.php
+++ b/libraries/wp-conditions/admin-functions.php
@@ -74 +74 @@
+					// FIX: esc_html( $args['id'] )   /* or esc_attr / wp_kses_post depending on context */
 					<?php if ( ! empty( $args['id'] ) ) : ?>id="<?php echo esc_attr( $args['id'] ); ?>"<?php endif; ?>
```

### ⚫ XSS — `libraries/wp-conditions/admin-functions.php:78` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/libraries/wp-conditions/admin-functions.php
+++ b/libraries/wp-conditions/admin-functions.php
@@ -78 +78 @@
+					// FIX: esc_html( $args['placeholder'] )   /* or esc_attr / wp_kses_post depending on context */
 					placeholder='<?php echo esc_attr( $args['placeholder'] ); ?>'
```

### ⚫ XSS — `libraries/wp-conditions/admin-functions.php:88` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/libraries/wp-conditions/admin-functions.php
+++ b/libraries/wp-conditions/admin-functions.php
@@ -88 +88 @@
+					// FIX: esc_html( $args['name'] )   /* or esc_attr / wp_kses_post depending on context */
 					name="<?php echo esc_attr( $args['name'] ); ?>"
```

### ⚫ XSS — `libraries/wp-conditions/admin-functions.php:89` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/libraries/wp-conditions/admin-functions.php
+++ b/libraries/wp-conditions/admin-functions.php
@@ -89 +89 @@
+					// FIX: esc_html( $args['id'] )   /* or esc_attr / wp_kses_post depending on context */
 					<?php if ( ! empty( $args['id'] ) ) : ?>id="<?php echo esc_attr( $args['id'] ); ?>"<?php endif; ?>
```

---

```
======================================
Round Summary

Target:          woocommerce-advanced-free-shipping
Version:         1.1.7.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 4
Root Cause:      type="<?php echo $args['type']; ?>"
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
