# Vulnerability Scan Report — `wp-retina-2x` v7.1.8

- Generated: 2026-07-24 11:02:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `eedbe4c8984953df5c3d2e7b8f8ddccff3eaa27986d0efe970f161e9300347da`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| ⚪ needs_review | 5 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `classes/rest.php:246` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/classes/rest.php
+++ b/classes/rest.php
@@ -246 +246 @@
+// FIX: sanitize_file_name( basename( $normal_file ) ) + base-dir containment check
 unlink( $normal_file );
```

### 🟢 PATH_TRAVERSAL — `classes/rest.php:250` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/classes/rest.php
+++ b/classes/rest.php
@@ -250 +250 @@
+// FIX: sanitize_file_name( basename( $webp_file ) ) + base-dir containment check
 unlink( $webp_file );
```

### 🟢 PATH_TRAVERSAL — `classes/rest.php:257` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/classes/rest.php
+++ b/classes/rest.php
@@ -257 +257 @@
+// FIX: sanitize_file_name( basename( $current_file ) ) + base-dir containment check
 unlink( $current_file );
```

### ⚪ XSS — `wr2x_image.php:30` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wr2x_image.php
+++ b/wr2x_image.php
@@ -30 +30 @@
+        // FIX: esc_html( $_debug_fh )   /* or esc_attr / wp_kses_post depending on context */
         fwrite($_debug_fh, print_r($_COOKIE, true)."\n\n");
```

### ⚪ PATH_TRAVERSAL — `wr2x_image.php:30` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wr2x_image.php
+++ b/wr2x_image.php
@@ -30 +30 @@
+        // FIX: sanitize_file_name( basename( $_debug_fh ) ) + base-dir containment check
         fwrite($_debug_fh, print_r($_COOKIE, true)."\n\n");
```

### ⚪ PATH_TRAVERSAL — `wr2x_image.php:32` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wr2x_image.php
+++ b/wr2x_image.php
@@ -32 +32 @@
+        // FIX: sanitize_file_name( basename( $_debug_fh ) ) + base-dir containment check
         fwrite($_debug_fh, "requested_uri:     {$requested_uri}\n");
```

### ⚪ PATH_TRAVERSAL — `wr2x_image.php:113` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wr2x_image.php
+++ b/wr2x_image.php
@@ -113 +113 @@
+                    // FIX: sanitize_file_name( basename( $_debug_fh ) ) + base-dir containment check
                     fwrite($_debug_fh, "received etag:     {$_SERVER['HTTP_IF_NONE_MATCH']}\n\n");
```

### ⚪ HEADER_INJECTION — `wr2x_image.php:163` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wr2x_image.php
+++ b/wr2x_image.php
@@ -163 +163 @@
+        // FIX: strip CR/LF and sanitize before header( $dpr )
         setcookie('devicePixelRatio', $dpr);
```

---

```
======================================
Round Summary

Target:          wp-retina-2x
Version:         7.1.8
Finding:         path_traversal via unlink
Status:          likely_true_positive_dataflow
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      unlink( $normal_file );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
