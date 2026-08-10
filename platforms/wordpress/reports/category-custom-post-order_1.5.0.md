# Vulnerability Scan Report — `category-custom-post-order` v1.5.0

- Generated: 2026-08-10 11:30:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a9717022862dd77b862c1bf6f244672df2e895260d2226956ec3b0c8143347b0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### ⚪ RCE — `src/PostsOrder.php:249` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/PostsOrder.php
+++ b/src/PostsOrder.php
@@ -249 +249 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $term_meta ) + allowlist
 		extract( $term_meta );
```

### ⚪ XSS — `src/PostsOrder.php:532` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/PostsOrder.php
+++ b/src/PostsOrder.php
@@ -532 +532 @@
+                // FIX: esc_html( $term_meta['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
                 <select <?php echo ( $term_meta['orderby'] == 'custom' || $term_meta['orderby'] == 'default' ) ? 'class="hidden"' : ''; ?>
```

### ⚪ XSS — `src/PostsOrder.php:539` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/PostsOrder.php
+++ b/src/PostsOrder.php
@@ -539 +539 @@
+                // FIX: esc_html( $term_meta['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
                 <p <?php echo $term_meta['orderby'] != 'postmeta' ? 'class="hidden"' : ''; ?> id="tpo_meta_value">
```

## Cross-verified false positives

### ⚫ XSS — `src/PostsOrder.php:528` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/PostsOrder.php
+++ b/src/PostsOrder.php
@@ -528 +528 @@
+                        // FIX: esc_html( $term_meta['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
                         <option <?php echo selected( $term_meta['orderby'], $key ); ?> value="<?php echo esc_attr( $key ); ?>"><?php echo esc_html( $val ); ?></option>
```

### ⚫ XSS — `src/PostsOrder.php:535` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/PostsOrder.php
+++ b/src/PostsOrder.php
@@ -535 +535 @@
+                        // FIX: esc_html( $term_meta['order'] )   /* or esc_attr / wp_kses_post depending on context */
                         <option <?php selected( $term_meta['order'], $key ); ?> value="<?php echo esc_attr( $key ); ?>"><?php echo esc_html( $val ); ?></option>
```

### ⚫ XSS — `src/PostsOrder.php:550` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/PostsOrder.php
+++ b/src/PostsOrder.php
@@ -550 +550 @@
+								// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 								echo "\n<option value='" . esc_attr( $key ) . "' " . selected( $term_meta['postmeta'], $key ) . ">" . esc_html( $key ) . "</option>";
```

### ⚫ XSS — `src/PostsOrder.php:558` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/PostsOrder.php
+++ b/src/PostsOrder.php
@@ -558 +558 @@
+                                // FIX: esc_html( $term_meta['postmetatype'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <option <?php selected( $term_meta['postmetatype'], $key ); ?> value="<?php echo esc_attr( $key ); ?>"><?php echo esc_html( $val ); ?></option>
```

---

```
======================================
Round Summary

Target:          category-custom-post-order
Version:         1.5.0
Finding:         rce via extract
Status:          needs_review
Candidates:      3  FalsePositives(x-verified): 4
Root Cause:      extract( $term_meta );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
