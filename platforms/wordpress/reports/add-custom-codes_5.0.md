# Vulnerability Scan Report — `add-custom-codes` v5.0

- Generated: 2026-07-17 13:35:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `47e28f3e2ab7299a9a8794376253a00c0acd3bc96f88313becce392597388451`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 4 |

## Findings (candidates / confirmed)

### 🔵 XSS — `custom-snippets.php:429` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/custom-snippets.php
+++ b/custom-snippets.php
@@ -429 +429 @@
+            // FIX: esc_html( $code )   /* or esc_attr / wp_kses_post depending on context */
             echo "<style>\n" . trim( (string) $code ) . "\n</style>\n";
```

### 🔵 XSS — `custom-snippets.php:434` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/custom-snippets.php
+++ b/custom-snippets.php
@@ -434 +434 @@
+            // FIX: esc_html( $code )   /* or esc_attr / wp_kses_post depending on context */
             echo "<script>\n" . trim( (string) $code ) . "\n</script>\n";
```

### 🔵 XSS — `custom-snippets.php:440` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/custom-snippets.php
+++ b/custom-snippets.php
@@ -440 +440 @@
+            // FIX: esc_html( $code )   /* or esc_attr / wp_kses_post depending on context */
             echo $code;
```

### 🔵 FILE_UPLOAD — `includes/import-export.php:83` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/import-export.php
+++ b/includes/import-export.php
@@ -83 +83 @@
+    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
     $move = wp_handle_upload( $_FILES['accodes_import_file'], $overrides );
```

---

```
======================================
Round Summary

Target:          add-custom-codes
Version:         5.0
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      echo "<style>\n" . trim( (string) $code ) . "\n</style>\n";
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
