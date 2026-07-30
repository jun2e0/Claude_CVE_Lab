# Vulnerability Scan Report — `wp-sweep` v1.2.0

- Generated: 2026-07-30 08:27:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `835289f059ac9702b285e8b03742ca621ed271c2db3851f3dfd907fd9c500595`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 14 |
| ⚫ likely_false_positive | 13 |

> Knowledge base has 27 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### ⚪ SQLI — `inc/class-wpsweep.php:258` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -258 +258 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count = $wpdb->get_var( "SELECT COUNT(*) FROM $wpdb->posts" );
```

### ⚪ SQLI — `inc/class-wpsweep.php:261` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -261 +261 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count = $wpdb->get_var( "SELECT COUNT(*) FROM $wpdb->postmeta" );
```

### ⚪ SQLI — `inc/class-wpsweep.php:264` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -264 +264 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count = $wpdb->get_var( "SELECT COUNT(*) FROM $wpdb->comments" );
```

### ⚪ SQLI — `inc/class-wpsweep.php:267` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -267 +267 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count = $wpdb->get_var( "SELECT COUNT(*) FROM $wpdb->commentmeta" );
```

### ⚪ SQLI — `inc/class-wpsweep.php:270` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -270 +270 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count = $wpdb->get_var( "SELECT COUNT(*) FROM $wpdb->users" );
```

### ⚪ SQLI — `inc/class-wpsweep.php:273` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -273 +273 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count = $wpdb->get_var( "SELECT COUNT(*) FROM $wpdb->usermeta" );
```

### ⚪ SQLI — `inc/class-wpsweep.php:276` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -276 +276 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count = $wpdb->get_var( "SELECT COUNT(*) FROM $wpdb->term_relationships" );
```

### ⚪ SQLI — `inc/class-wpsweep.php:279` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -279 +279 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count = $wpdb->get_var( "SELECT COUNT(*) FROM $wpdb->term_taxonomy" );
```

### ⚪ SQLI — `inc/class-wpsweep.php:282` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -282 +282 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count = $wpdb->get_var( "SELECT COUNT(*) FROM $wpdb->terms" );
```

### ⚪ SQLI — `inc/class-wpsweep.php:285` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -285 +285 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count = $wpdb->get_var( "SELECT COUNT(*) FROM $wpdb->termmeta" );
```

### ⚪ SQLI — `inc/class-wpsweep.php:288` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -288 +288 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count = $wpdb->get_var( "SELECT COUNT(*) FROM $wpdb->options" );
```

### ⚪ SQLI — `inc/class-wpsweep.php:291` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -291 +291 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count = count( $wpdb->get_col( 'SHOW TABLES' ) );
```

### ⚪ SQLI — `inc/class-wpsweep.php:360` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -360 +360 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count                         = $wpdb->get_var( "SELECT COUNT(object_id) FROM $wpdb->term_relationships AS tr INNER JOIN $wpdb->term_taxonomy AS tt ON tr.term_taxonomy_id = tt.term_taxonomy_id WHERE tt.taxonomy NOT IN ('$orphan_term_relationships_sql') AND tr.object_id NOT IN (SELECT ID FROM $wpdb->posts)" ); // phpcs:ignore
```

### ⚪ SQLI — `inc/class-wpsweep.php:390` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -390 +390 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count = count( $wpdb->get_col( 'SHOW TABLES' ) );
```

## Cross-verified false positives

### ⚫ SQLI — `inc/class-wpsweep.php:314` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -314 +314 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count = $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(ID) FROM $wpdb->posts WHERE post_type = %s", 'revision' ) );
```

### ⚫ SQLI — `inc/class-wpsweep.php:317` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -317 +317 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count = $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(ID) FROM $wpdb->posts WHERE post_status = %s", 'auto-draft' ) );
```

### ⚫ SQLI — `inc/class-wpsweep.php:320` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -320 +320 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count = $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(ID) FROM $wpdb->posts WHERE post_status = %s", 'trash' ) );
```

### ⚫ SQLI — `inc/class-wpsweep.php:323` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -323 +323 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count = $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(comment_ID) FROM $wpdb->comments WHERE comment_approved = %s", '0' ) );
```

### ⚫ SQLI — `inc/class-wpsweep.php:326` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -326 +326 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count = $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(comment_ID) FROM $wpdb->comments WHERE comment_approved = %s", 'spam' ) );
```

### ⚫ SQLI — `inc/class-wpsweep.php:329` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -329 +329 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count = $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(comment_ID) FROM $wpdb->comments WHERE (comment_approved = %s OR comment_approved = %s)", 'trash', 'post-trashed' ) );
```

### ⚫ SQLI — `inc/class-wpsweep.php:332` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -332 +332 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count = $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(option_id) FROM $wpdb->options WHERE option_name LIKE(%s)", '%\_transient\_%' ) );
```

### ⚫ SQLI — `inc/class-wpsweep.php:338` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -338 +338 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count                           = empty( $ex_args ) ? $wpdb->get_var( $sql ) : $wpdb->get_var( $wpdb->prepare( $sql, $ex_args ) );
```

### ⚫ SQLI — `inc/class-wpsweep.php:344` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -344 +344 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count                           = empty( $ex_args ) ? $wpdb->get_var( $sql ) : $wpdb->get_var( $wpdb->prepare( $sql, $ex_args ) );
```

### ⚫ SQLI — `inc/class-wpsweep.php:350` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -350 +350 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count                           = empty( $ex_args ) ? $wpdb->get_var( $sql ) : $wpdb->get_var( $wpdb->prepare( $sql, $ex_args ) );
```

### ⚫ SQLI — `inc/class-wpsweep.php:356` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -356 +356 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count                           = empty( $ex_args ) ? $wpdb->get_var( $sql ) : $wpdb->get_var( $wpdb->prepare( $sql, $ex_args ) );
```

### ⚫ SQLI — `inc/class-wpsweep.php:363` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -363 +363 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count = $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(t.term_id) FROM $wpdb->terms AS t INNER JOIN $wpdb->term_taxonomy AS tt ON t.term_id = tt.term_id WHERE tt.count = %d AND t.term_id NOT IN (" . implode( ',', $this->get_excluded_termids() ) . ')', 0 ) ); // phpcs:ignore
```

### ⚫ SQLI — `inc/class-wpsweep.php:393` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wpsweep.php
+++ b/inc/class-wpsweep.php
@@ -393 +393 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 				$count = $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(meta_id) FROM $wpdb->postmeta WHERE meta_key LIKE(%s)", '%_oembed_%' ) );
```

---

```
======================================
Round Summary

Target:          wp-sweep
Version:         1.2.0
Finding:         sqli via wpdb->get_var
Status:          needs_review
Candidates:      14  FalsePositives(x-verified): 13
Root Cause:      $count = $wpdb->get_var( "SELECT COUNT(*) FROM $wpdb->posts" );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
