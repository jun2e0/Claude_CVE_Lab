# Vulnerability Scan Report — `vk-all-in-one-expansion-unit` v9.118.0

- Generated: 2026-07-17 08:26:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7248e33985cfedd49ea3ca8f08da8861bd7800cf81e663d2ed5e7526ff76fc02`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 RCE — `inc/call-to-action/package/class-vk-call-to-action.php:205` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/call-to-action/package/class-vk-call-to-action.php
+++ b/inc/call-to-action/package/class-vk-call-to-action.php
@@ -205 +205 @@
+									// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
 									$data = call_user_func( $escape, $data );
```

### 🔵 RCE — `inc/call-to-action/package/class-vk-call-to-action.php:209` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/call-to-action/package/class-vk-call-to-action.php
+++ b/inc/call-to-action/package/class-vk-call-to-action.php
@@ -209 +209 @@
+								// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
 								$data = call_user_func( $custom_field_options['escape_type'], $_POST[ $custom_field_name ] );
```

## Cross-verified false positives

### ⚫ XSS — `inc/css-customize/css-customize-edit.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/css-customize/css-customize-edit.php
+++ b/inc/css-customize/css-customize-edit.php
@@ -9 +9 @@
+	// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 	<form action="<?php echo esc_attr( $_SERVER['REQUEST_URI'] ); ?>" method="post" id="template">
```

---

```
======================================
Round Summary

Target:          vk-all-in-one-expansion-unit
Version:         9.118.0
Finding:         rce via call_user_func
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $data = call_user_func( $escape, $data );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
