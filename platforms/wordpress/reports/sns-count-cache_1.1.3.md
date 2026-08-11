# Vulnerability Scan Report — `sns-count-cache` v1.1.3

- Generated: 2026-08-11 05:57:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c35657c16b803ba9f1d9e016a8413a7036190d467cb8b40b861d640492230ae7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 29 |

## Cross-verified false positives

### ⚫ XSS — `includes/admin-hot-content.php:237` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-hot-content.php
+++ b/includes/admin-hot-content.php
@@ -237 +237 @@
+													// FIX: esc_html( $sns_counts[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 													echo esc_html( number_format( (int) $sns_counts[ $sns ] ) );
```

### ⚫ XSS — `includes/admin-hot-content.php:240` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-hot-content.php
+++ b/includes/admin-hot-content.php
@@ -240 +240 @@
+														// FIX: esc_html( $sns_deltas[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 														echo ' (<span class="delta-rise">+' . esc_html( number_format( (int) $sns_deltas[ $sns ] ) ) . '</span>)';
```

### ⚫ XSS — `includes/admin-hot-content.php:242` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-hot-content.php
+++ b/includes/admin-hot-content.php
@@ -242 +242 @@
+														// FIX: esc_html( $sns_deltas[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 														echo ' (<span class="delta-fall">' . esc_html( number_format( (int) $sns_deltas[ $sns ] ) ) . '</span>)';
```

### ⚫ XSS — `includes/admin-hot-content.php:268` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-hot-content.php
+++ b/includes/admin-hot-content.php
@@ -268 +268 @@
+													// FIX: esc_html( $sns_counts[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 													echo esc_html( number_format( (int) $sns_counts[ $sns ] ) );
```

### ⚫ XSS — `includes/admin-hot-content.php:271` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-hot-content.php
+++ b/includes/admin-hot-content.php
@@ -271 +271 @@
+														// FIX: esc_html( $sns_deltas[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 														echo ' (<span class="delta-rise">+' . esc_html( number_format( (int) $sns_deltas[ $sns ] ) ) . '</span>)';
```

### ⚫ XSS — `includes/admin-hot-content.php:273` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-hot-content.php
+++ b/includes/admin-hot-content.php
@@ -273 +273 @@
+														// FIX: esc_html( $sns_deltas[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 														echo ' (<span class="delta-fall">' . esc_html( number_format( (int) $sns_deltas[ $sns ] ) ) . '</span>)';
```

### ⚫ XSS — `includes/admin-share-count.php:167` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-share-count.php
+++ b/includes/admin-share-count.php
@@ -167 +167 @@
+															// FIX: esc_html( $sns_counts[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 															echo esc_html( number_format( (int) $sns_counts[ $sns ] ) );
```

### ⚫ XSS — `includes/admin-share-count.php:170` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-share-count.php
+++ b/includes/admin-share-count.php
@@ -170 +170 @@
+																// FIX: esc_html( $sns_deltas[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 																echo ' (<span class="delta-rise">+' . esc_html( number_format( (int) $sns_deltas[ $sns ] ) ) . '</span>)';
```

### ⚫ XSS — `includes/admin-share-count.php:172` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-share-count.php
+++ b/includes/admin-share-count.php
@@ -172 +172 @@
+																// FIX: esc_html( $sns_deltas[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 																echo ' (<span class="delta-fall">' . esc_html( number_format( (int) $sns_deltas[ $sns ] ) ) . '</span>)';
```

### ⚫ XSS — `includes/admin-share-count.php:190` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-share-count.php
+++ b/includes/admin-share-count.php
@@ -190 +190 @@
+															// FIX: esc_html( $sns_counts[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 															echo esc_html( number_format( (int) $sns_counts[ $sns ] ) );
```

### ⚫ XSS — `includes/admin-share-count.php:217` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-share-count.php
+++ b/includes/admin-share-count.php
@@ -217 +217 @@
+																// FIX: esc_html( $sns_counts[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 																echo esc_html( number_format( (int) $sns_counts[ $sns ] ) );
```

### ⚫ XSS — `includes/admin-share-count.php:220` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-share-count.php
+++ b/includes/admin-share-count.php
@@ -220 +220 @@
+																	// FIX: esc_html( $sns_deltas[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 																	echo ' (<span class="delta-rise">+' . esc_html( number_format( (int) $sns_deltas[ $sns ] ) ) . '</span>)';
```

### ⚫ XSS — `includes/admin-share-count.php:222` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-share-count.php
+++ b/includes/admin-share-count.php
@@ -222 +222 @@
+																	// FIX: esc_html( $sns_deltas[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 																	echo ' (<span class="delta-fall">' . esc_html( number_format( (int) $sns_deltas[ $sns ] ) ) . '</span>)';
```

### ⚫ XSS — `includes/admin-share-count.php:240` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-share-count.php
+++ b/includes/admin-share-count.php
@@ -240 +240 @@
+																// FIX: esc_html( $sns_counts[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 																echo esc_html( number_format( (int) $sns_counts[ $sns ] ) );
```

### ⚫ XSS — `includes/admin-share-count.php:279` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-share-count.php
+++ b/includes/admin-share-count.php
@@ -279 +279 @@
+															// FIX: esc_html( $sns_counts[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 															echo esc_html( number_format( (int) $sns_counts[ $sns ] ) );
```

### ⚫ XSS — `includes/admin-share-count.php:282` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-share-count.php
+++ b/includes/admin-share-count.php
@@ -282 +282 @@
+																// FIX: esc_html( $sns_deltas[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 																echo ' (<span class="delta-rise">+' . esc_html( number_format( (int) $sns_deltas[ $sns ] ) ) . '</span>)';
```

### ⚫ XSS — `includes/admin-share-count.php:284` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-share-count.php
+++ b/includes/admin-share-count.php
@@ -284 +284 @@
+																// FIX: esc_html( $sns_deltas[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 																echo ' (<span class="delta-fall">' . esc_html( number_format( (int) $sns_deltas[ $sns ] ) ) . '</span>)';
```

### ⚫ XSS — `includes/admin-share-count.php:303` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-share-count.php
+++ b/includes/admin-share-count.php
@@ -303 +303 @@
+															// FIX: esc_html( $sns_counts[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 															echo esc_html( number_format( (int) $sns_counts[ $sns ] ) );
```

### ⚫ XSS — `includes/admin-share-count.php:330` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-share-count.php
+++ b/includes/admin-share-count.php
@@ -330 +330 @@
+																// FIX: esc_html( $sns_counts[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 																echo esc_html( number_format( (int) $sns_counts[ $sns ] ) );
```

### ⚫ XSS — `includes/admin-share-count.php:333` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-share-count.php
+++ b/includes/admin-share-count.php
@@ -333 +333 @@
+																	// FIX: esc_html( $sns_deltas[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 																	echo ' (<span class="delta-rise">+' . esc_html( number_format( (int) $sns_deltas[ $sns ] ) ) . '</span>)';
```

### ⚫ XSS — `includes/admin-share-count.php:335` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-share-count.php
+++ b/includes/admin-share-count.php
@@ -335 +335 @@
+																	// FIX: esc_html( $sns_deltas[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 																	echo ' (<span class="delta-fall">' . esc_html( number_format( (int) $sns_deltas[ $sns ] ) ) . '</span>)';
```

### ⚫ XSS — `includes/admin-share-count.php:353` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-share-count.php
+++ b/includes/admin-share-count.php
@@ -353 +353 @@
+																// FIX: esc_html( $sns_counts[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 																echo esc_html( number_format( (int) $sns_counts[ $sns ] ) );
```

### ⚫ XSS — `includes/admin-share-count.php:401` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-share-count.php
+++ b/includes/admin-share-count.php
@@ -401 +401 @@
+													// FIX: esc_html( $sns_counts[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 													echo esc_html( number_format( (int) $sns_counts[ $sns ] ) );
```

### ⚫ XSS — `includes/admin-share-count.php:409` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-share-count.php
+++ b/includes/admin-share-count.php
@@ -409 +409 @@
+															// FIX: esc_html( $sns_deltas[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 															echo ' (<span class="delta-rise">+' . esc_html( number_format( (int) $sns_deltas[ $sns ] ) ) . '</span>)';
```

### ⚫ XSS — `includes/admin-share-count.php:411` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-share-count.php
+++ b/includes/admin-share-count.php
@@ -411 +411 @@
+															// FIX: esc_html( $sns_deltas[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 															echo ' (<span class="delta-fall">' . esc_html( number_format( (int) $sns_deltas[ $sns ] ) ) . '</span>)';
```

### ⚫ XSS — `includes/admin-share-count.php:436` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-share-count.php
+++ b/includes/admin-share-count.php
@@ -436 +436 @@
+													// FIX: esc_html( $sns_counts[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 													echo esc_html( number_format( (int) $sns_counts[ $sns ] ) );
```

### ⚫ XSS — `includes/admin-share-count.php:444` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-share-count.php
+++ b/includes/admin-share-count.php
@@ -444 +444 @@
+															// FIX: esc_html( $sns_deltas[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 															echo ' (<span class="delta-rise">+' . esc_html( number_format( (int) $sns_deltas[ $sns ] ) ) . '</span>)';
```

### ⚫ XSS — `includes/admin-share-count.php:446` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-share-count.php
+++ b/includes/admin-share-count.php
@@ -446 +446 @@
+															// FIX: esc_html( $sns_deltas[ $sns ] )   /* or esc_attr / wp_kses_post depending on context */
 															echo ' (<span class="delta-fall">' . esc_html( number_format( (int) $sns_deltas[ $sns ] ) ) . '</span>)';
```

### ⚫ XSS — `sns-count-cache.php:2810` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sns-count-cache.php
+++ b/sns-count-cache.php
@@ -2810 +2810 @@
+					// FIX: esc_html( $callback )   /* or esc_attr / wp_kses_post depending on context */
 					echo esc_js( $callback ) . '(' . wp_json_encode( $return ) . ')';
```

---

```
======================================
Round Summary

Target:          sns-count-cache
Version:         1.1.3
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 29
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
