# Vulnerability Scan Report — `booking-manager` v2.1.20

- Generated: 2026-08-10 05:02:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ecad52a813034e04ca1058c5df3b696660d38a31a5facd40697df6ed52a84dd7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `core/wpbm-core.php:160` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $option)]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/core/wpbm-core.php
+++ b/core/wpbm-core.php
@@ -160 +160 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return delete_option($option );
```

### 🟢 LFI — `core/wpbm-functions.php:1153` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $value_trimmed)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/core/wpbm-functions.php
+++ b/core/wpbm-functions.php
@@ -1153 +1153 @@
+// FIX: use an allowlist; validate_file($wpdb) and restrict to a known base dir
 return $wpdb->esc_like( $value_trimmed );                           // Its require minimum WP 4.0.0
```

## Cross-verified false positives

### ⚫ XSS — `core/admin/page-root-ics.php:491` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/page-root-ics.php
+++ b/core/admin/page-root-ics.php
@@ -491 +491 @@
-		<code>[booking-manager-listing url='<?php echo esc_url(  $_POST[ 'params' ][ 'wpbm_listing_url'] ); ?>' from='any' until='any']</code> 		
+		// FIX: esc_html( $_POST[ 'params' ] )   /* or esc_attr / wp_kses_post depending on context */
+		<code>[booking-manager-listing url='<?php echo esc_url(  $_POST[ 'params' ][ 'wpbm_listing_url'] ); ?>' from='any' until='any']</code>
```

---

```
======================================
Round Summary

Target:          booking-manager
Version:         2.1.20
Finding:         options_write via delete_option
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      return delete_option($option );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
