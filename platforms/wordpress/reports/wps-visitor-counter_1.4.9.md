# Vulnerability Scan Report — `wps-visitor-counter` v1.4.9

- Generated: 2026-08-12 02:04:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7cacb3b90ef18284d276e28c9a94bf7a6a22ac3dfe2979a90b0391ecd8c06c2d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `wps-visitor-counter-count.php:25` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler wps_count_page_visit is [PUBLIC | HIGH] with guard=wps-nonce and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `wps-visitor-counter-options-general.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wps-visitor-counter-options-general.php
+++ b/wps-visitor-counter-options-general.php
@@ -41 +41 @@
+        		// FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
         		<form method="post" action="<?php echo esc_url_raw( isset( $_SERVER["REQUEST_URI"] ) ? wp_unslash( $_SERVER["REQUEST_URI"] ) : '' ); ?>" class="wps_plugin_main_form">
```

### ⚫ XSS — `wps-visitor-counter-options-general.php:111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wps-visitor-counter-options-general.php
+++ b/wps-visitor-counter-options-general.php
@@ -111 +111 @@
+				// FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
 				<form method="post" action="<?php echo esc_url_raw( isset( $_SERVER["REQUEST_URI"] ) ? wp_unslash( $_SERVER["REQUEST_URI"] ) : '' ); ?>">
```

### ⚫ XSS — `wps-visitor-counter-options-general.php:136` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wps-visitor-counter-options-general.php
+++ b/wps-visitor-counter-options-general.php
@@ -136 +136 @@
+	// FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
 	<form method="post" action="<?php echo esc_url_raw( isset( $_SERVER["REQUEST_URI"] ) ? wp_unslash( $_SERVER["REQUEST_URI"] ) : '' ); ?>">
```

---

```
======================================
Round Summary

Target:          wps-visitor-counter
Version:         1.4.9
Finding:         broken_access_control via direct SQL write
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      $wpdb->query( $wpdb->prepare( "INSERT INTO `" . WPS_VC_TABLE_NAME . "` (`ip`, `d
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
