# Vulnerability Scan Report — `image-source-control-isc` v3.11.0

- Generated: 2026-08-11 04:07:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fc577e3fb9a97d5f89694c845170c5deea5233e215c960b95aefd1bca4171c7a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 11 |
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/image-sources/renderer/global-list.php:359` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/image-sources/renderer/global-list.php
+++ b/includes/image-sources/renderer/global-list.php
@@ -359 +359 @@
+				// FIX: esc_html( $page_link )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="<?php echo $page_link . $query_string . $isc_query_tag . ( $page - 1 ); ?>" class="prev page-numbers"><?php echo $prev_text; ?></a>
```

### 🟠 XSS — `includes/image-sources/renderer/global-list.php:366` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/image-sources/renderer/global-list.php
+++ b/includes/image-sources/renderer/global-list.php
@@ -366 +366 @@
+					// FIX: esc_html( $page_link )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="<?php echo $page_link . $query_string . $isc_query_tag; ?>1" class="page-numbers">1</a>
```

### 🟠 XSS — `includes/image-sources/renderer/global-list.php:368` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/image-sources/renderer/global-list.php
+++ b/includes/image-sources/renderer/global-list.php
@@ -368 +368 @@
+					// FIX: esc_html( $page_link )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="<?php echo $page_link . $query_string . $isc_query_tag . ( $page - 2 ); ?>" class="page-numbers"><?php echo $page - 2; ?></a>
```

### 🟠 XSS — `includes/image-sources/renderer/global-list.php:369` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/image-sources/renderer/global-list.php
+++ b/includes/image-sources/renderer/global-list.php
@@ -369 +369 @@
+					// FIX: esc_html( $page_link )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="<?php echo $page_link . $query_string . $isc_query_tag . ( $page - 1 ); ?>" class="page-numbers"><?php echo $page - 1; ?></a>
```

### 🟠 XSS — `includes/image-sources/renderer/global-list.php:380` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/image-sources/renderer/global-list.php
+++ b/includes/image-sources/renderer/global-list.php
@@ -380 +380 @@
+							// FIX: esc_html( $page_link )   /* or esc_attr / wp_kses_post depending on context */
 							<a href="<?php echo $page_link . $query_string . $isc_query_tag . $i; ?>" class="page-numbers"><?php echo $i; ?></a>
```

### 🟠 XSS — `includes/image-sources/renderer/global-list.php:388` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/image-sources/renderer/global-list.php
+++ b/includes/image-sources/renderer/global-list.php
@@ -388 +388 @@
+					// FIX: esc_html( $page_link )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="<?php echo $page_link . $query_string . $isc_query_tag . ( $page + 1 ); ?>" class="page-numbers"><?php echo $page + 1; ?></a>
```

### 🟠 XSS — `includes/image-sources/renderer/global-list.php:389` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/image-sources/renderer/global-list.php
+++ b/includes/image-sources/renderer/global-list.php
@@ -389 +389 @@
+					// FIX: esc_html( $page_link )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="<?php echo $page_link . $query_string . $isc_query_tag . ( $page + 2 ); ?>" class="page-numbers"><?php echo $page + 2; ?></a>
```

### 🟠 XSS — `includes/image-sources/renderer/global-list.php:391` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/image-sources/renderer/global-list.php
+++ b/includes/image-sources/renderer/global-list.php
@@ -391 +391 @@
+					// FIX: esc_html( $page_link )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="<?php echo $page_link . $query_string . $isc_query_tag . $max_page; ?>" class="page-numbers"><?php echo $max_page; ?></a>
```

### 🟠 XSS — `includes/image-sources/renderer/global-list.php:396` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/image-sources/renderer/global-list.php
+++ b/includes/image-sources/renderer/global-list.php
@@ -396 +396 @@
+						// FIX: esc_html( $page_link )   /* or esc_attr / wp_kses_post depending on context */
 						<a href="<?php echo $page_link . $query_string . $isc_query_tag . $i; ?>" class="page-numbers"><?php echo $i; ?></a>
```

### 🟠 XSS — `includes/image-sources/renderer/global-list.php:408` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/image-sources/renderer/global-list.php
+++ b/includes/image-sources/renderer/global-list.php
@@ -408 +408 @@
+						// FIX: esc_html( $page_link )   /* or esc_attr / wp_kses_post depending on context */
 						<a href="<?php echo $page_link . $query_string . $isc_query_tag . $i; ?>" class="page-numbers"><?php echo (int) $i; ?></a>
```

### 🟠 XSS — `includes/image-sources/renderer/global-list.php:415` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/image-sources/renderer/global-list.php
+++ b/includes/image-sources/renderer/global-list.php
@@ -415 +415 @@
+				// FIX: esc_html( $page_link )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="<?php echo $page_link . $query_string . $isc_query_tag . ( $page + 1 ); ?>" class="next page-numbers"><?php echo $next_text; ?></a>
```

### 🟢 XSS — `includes/log.php:81` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $message)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/log.php
+++ b/includes/log.php
@@ -81 +81 @@
+// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 $message = is_array( $message ) ? print_r( $message, true ) : $message;
```

### 🟢 DESERIALIZE — `includes/unused-images.php:80` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $image_metadata)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/unused-images.php
+++ b/includes/unused-images.php
@@ -80 +80 @@
+// FIX: json_decode($image_metadata) OR unserialize($image_metadata, ['allowed_classes' => false])
 $image_metadata = Helpers::maybe_unserialize( $image_metadata );
```

---

```
======================================
Round Summary

Target:          image-source-control-isc
Version:         3.11.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      13  FalsePositives(x-verified): 0
Root Cause:      <a href="<?php echo $page_link . $query_string . $isc_query_tag . ( $page - 1 );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
