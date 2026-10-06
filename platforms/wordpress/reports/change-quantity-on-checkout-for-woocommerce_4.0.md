# Vulnerability Scan Report — `change-quantity-on-checkout-for-woocommerce` v4.0

- Generated: 2026-10-06 05:57:31Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c1fe13eeb4cd779edd07d714aa48705231b58151ded119d61c3053c7db0f5de7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/cqoc-admin - backup.php:70` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/cqoc-admin - backup.php
+++ b/includes/cqoc-admin - backup.php
@@ -70 +70 @@
-                <a href="?page=<?php echo $_GET['page']; ?>&tab=block" 
+                // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
+                <a href="?page=<?php echo $_GET['page']; ?>&tab=block"
```

### 🟠 XSS — `includes/cqoc-admin - backup.php:74` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/cqoc-admin - backup.php
+++ b/includes/cqoc-admin - backup.php
@@ -74 +74 @@
-                <a href="?page=<?php echo $_GET['page']; ?>&tab=classic" 
+                // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
+                <a href="?page=<?php echo $_GET['page']; ?>&tab=classic"
```

### 🟠 XSS — `includes/cqoc-admin - backup.php:78` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/cqoc-admin - backup.php
+++ b/includes/cqoc-admin - backup.php
@@ -78 +78 @@
-                <!-- <a href="?page=<?php //echo $_GET['page']; ?>&tab=classic" 
+                // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
+                <!-- <a href="?page=<?php //echo $_GET['page']; ?>&tab=classic"
```

### 🟠 XSS — `includes/cqoc-admin.php:95` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/cqoc-admin.php
+++ b/includes/cqoc-admin.php
@@ -95 +95 @@
-                    <a href="?page=<?php echo $_GET['page']; ?>&tab=block" 
+                    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
+                    <a href="?page=<?php echo $_GET['page']; ?>&tab=block"
```

### 🟠 XSS — `includes/cqoc-admin.php:99` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/cqoc-admin.php
+++ b/includes/cqoc-admin.php
@@ -99 +99 @@
-                    <a href="?page=<?php echo $_GET['page']; ?>&tab=classic" 
+                    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
+                    <a href="?page=<?php echo $_GET['page']; ?>&tab=classic"
```

---

```
======================================
Round Summary

Target:          change-quantity-on-checkout-for-woocommerce
Version:         4.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      <a href="?page=<?php echo $_GET['page']; ?>&tab=block"
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
