# Vulnerability Scan Report — `add-to-any` v1.8.18

- Generated: 2026-07-24 17:22:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e153c6d909ea5858d26d357283350f485ef8d0d18d07eaca2920ce3a4956f421`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ XSS — `addtoany.admin.php:458` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addtoany.admin.php
+++ b/addtoany.admin.php
@@ -458 +458 @@
+		// FIX: esc_html( $current_screen )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="<?php echo admin_url( 'options-general.php?page=addtoany' ); ?>" class="nav-tab<?php if ( 'default' == $current_screen ) echo ' nav-tab-active'; ?>"><?php esc_html_e( 'Standard', 'add-to-any' ); ?></a>
```

### ⚫ XSS — `addtoany.admin.php:459` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addtoany.admin.php
+++ b/addtoany.admin.php
@@ -459 +459 @@
+		// FIX: esc_html( $current_screen )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="<?php echo esc_url( add_query_arg( array( 'action' => 'floating' ), admin_url( 'options-general.php?page=addtoany' ) ) ); ?>" class="nav-tab<?php if ( 'floating' == $current_screen ) echo ' nav-tab-active'; ?>"><?php esc_html_e( 'Floating', 'add-to-any' ); ?></a>
```

---

```
======================================
Round Summary

Target:          add-to-any
Version:         1.8.18
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
