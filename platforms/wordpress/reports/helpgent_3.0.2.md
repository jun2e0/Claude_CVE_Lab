# Vulnerability Scan Report — `helpgent` v3.0.2

- Generated: 2026-07-17 16:47:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `35a1e80e34c18f2d04125bc7c2158d2045d247a1eccc7df57cb9699db47fb028`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 DESERIALIZE — `app/Utils/AttemptValidator.php:71` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/app/Utils/AttemptValidator.php
+++ b/app/Utils/AttemptValidator.php
@@ -71 +71 @@
+        // FIX: json_decode($attempt) OR unserialize($attempt, ['allowed_classes' => false])
         $attempt = maybe_unserialize( base64_decode( $_COOKIE[$this->key] ) );
```

### ⚪ LFI — `app/Http/Controllers/AttachmentController.php:286` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/Http/Controllers/AttachmentController.php
+++ b/app/Http/Controllers/AttachmentController.php
@@ -286 +286 @@
+            // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
             $content = file_get_contents( $file_path );
```

### ⚪ HEADER_INJECTION — `app/Utils/AttemptValidator.php:47` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/Utils/AttemptValidator.php
+++ b/app/Utils/AttemptValidator.php
@@ -47 +47 @@
+        // FIX: strip CR/LF and sanitize before header( $this )
         setcookie( $this->key, base64_encode( serialize( $attempt ) ), time() + YEAR_IN_SECONDS, '/' );
```

## Cross-verified false positives

### ⚫ SQLI — `app/Http/Controllers/Admin/FormController.php:547` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Http/Controllers/Admin/FormController.php
+++ b/app/Http/Controllers/Admin/FormController.php
@@ -547 +547 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
             $wpdb->query( $wpdb->prepare( "update {$wpdb->prefix}helpgent_element_answers set value = JSON_REMOVE(value, JSON_UNQUOTE(JSON_SEARCH(value, 'one', %s))) where form_id = %s and element_id = %s and value like %s", $value, $form_id, $element_id, "%{$value}%" ) );
```

---

```
======================================
Round Summary

Target:          helpgent
Version:         3.0.2
Finding:         deserialize via maybe_unserialize
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      $attempt = maybe_unserialize( base64_decode( $_COOKIE[$this->key] ) );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
