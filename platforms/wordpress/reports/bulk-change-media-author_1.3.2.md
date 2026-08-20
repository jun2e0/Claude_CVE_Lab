# Vulnerability Scan Report — `bulk-change-media-author` v1.3.2

- Generated: 2026-08-20 23:56:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a124f06dbe7a6de72fc4cd5727335d04d99608dde96ed16298fbb0be8254320a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `bulk-change-media-author.php:98` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/bulk-change-media-author.php
+++ b/bulk-change-media-author.php
@@ -98 +98 @@
+			// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 			<form action="<?php echo $_SERVER['REQUEST_URI']; ?>">
```

### 🟠 XSS — `bulk-change-media-author.php:117` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/bulk-change-media-author.php
+++ b/bulk-change-media-author.php
@@ -117 +117 @@
+			 // FIX: esc_html( $author )   /* or esc_attr / wp_kses_post depending on context */
 			 echo get_the_author_meta('display_name', $author) . '. ';
```

### 🟠 XSS — `bulk-change-media-author.php:132` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/bulk-change-media-author.php
+++ b/bulk-change-media-author.php
@@ -132 +132 @@
+			// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 			<form action="<?php echo $_SERVER['REQUEST_URI']; ?>">
```

### 🟡 XSS — `bulk-change-media-author.php:157` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/bulk-change-media-author.php
+++ b/bulk-change-media-author.php
@@ -157 +157 @@
+// FIX: esc_html( $media_id )   /* or esc_attr / wp_kses_post depending on context */
 echo '<a href="'. get_edit_post_link($media_id) . '" target="_blank">';
```

## Cross-verified false positives

### ⚫ XSS — `bulk-change-media-author.php:135` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bulk-change-media-author.php
+++ b/bulk-change-media-author.php
@@ -135 +135 @@
+				// FIX: esc_html( $media )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="media" value="<?php echo urlencode($media); ?>" />
```

---

```
======================================
Round Summary

Target:          bulk-change-media-author
Version:         1.3.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      <form action="<?php echo $_SERVER['REQUEST_URI']; ?>">
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
