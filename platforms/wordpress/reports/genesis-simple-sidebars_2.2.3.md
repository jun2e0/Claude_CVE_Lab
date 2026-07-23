# Vulnerability Scan Report — `genesis-simple-sidebars` v2.2.3

- Generated: 2026-07-23 12:59:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ae6032d4356ffbd190b6c85df54f2ab46c711e7856d0298c69843afe527787ec`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ XSS — `includes/views/admin-edit.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-edit.php
+++ b/includes/views/admin-edit.php
@@ -35 +35 @@
+		// FIX: esc_html( $_REQUEST['id'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="text" value="<?php echo esc_html( sanitize_text_field( wp_unslash( $_REQUEST['id'] ) ) ); ?>" size="40" readonly />
```

### ⚫ XSS — `includes/views/admin-edit.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/admin-edit.php
+++ b/includes/views/admin-edit.php
@@ -36 +36 @@
+		// FIX: esc_html( $_REQUEST['id'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input name="edit_sidebar[id]" id="edit_sidebar[id]" type="hidden" value="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['id'] ) ) ); ?>" size="40" />
```

---

```
======================================
Round Summary

Target:          genesis-simple-sidebars
Version:         2.2.3
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
