# Vulnerability Scan Report — `wp-responsive-photo-gallery` v1.0.17

- Generated: 2026-07-17 05:20:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f845ca978323da379efd2e051f5fc66acd5650b575c671b11d8525e3f99e7118`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 12 |
| 🔵 inconclusive_authgated | 4 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `wp-responsive-photo-gallery.php:1324` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-photo-gallery.php
+++ b/wp-responsive-photo-gallery.php
@@ -1324 +1324 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $rows )   /* never interpolate raw */
 $rows = $wpdb->get_results ( $query ,ARRAY_A);
```

### 🟡 SQLI — `wp-responsive-photo-gallery.php:1637` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-photo-gallery.php
+++ b/wp-responsive-photo-gallery.php
@@ -1637 +1637 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query($query);
```

### 🟡 SQLI — `wp-responsive-photo-gallery.php:1729` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-photo-gallery.php
+++ b/wp-responsive-photo-gallery.php
@@ -1729 +1729 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query($query);
```

### 🟡 SQLI — `wp-responsive-photo-gallery.php:3735` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-photo-gallery.php
+++ b/wp-responsive-photo-gallery.php
@@ -3735 +3735 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $rows )   /* never interpolate raw */
 $rows = $wpdb->get_results ( $query ,ARRAY_A);
```

### 🟡 SQLI — `wp-responsive-photo-gallery.php:4130` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-photo-gallery.php
+++ b/wp-responsive-photo-gallery.php
@@ -4130 +4130 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query ( $query );
```

### 🟡 SQLI — `wp-responsive-photo-gallery.php:4192` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-photo-gallery.php
+++ b/wp-responsive-photo-gallery.php
@@ -4192 +4192 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query ( $query );
```

### 🟡 SQLI — `wp-responsive-photo-gallery.php:4290` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-photo-gallery.php
+++ b/wp-responsive-photo-gallery.php
@@ -4290 +4290 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query ( $query );
```

### 🟡 SQLI — `wp-responsive-photo-gallery.php:4356` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-photo-gallery.php
+++ b/wp-responsive-photo-gallery.php
@@ -4356 +4356 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query ( $query );
```

### 🟡 SQLI — `wp-responsive-photo-gallery.php:4456` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-photo-gallery.php
+++ b/wp-responsive-photo-gallery.php
@@ -4456 +4456 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query ( $query );
```

### 🟡 SQLI — `wp-responsive-photo-gallery.php:4521` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-photo-gallery.php
+++ b/wp-responsive-photo-gallery.php
@@ -4521 +4521 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query ( $query );
```

### 🟡 SQLI — `wp-responsive-photo-gallery.php:6828` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-photo-gallery.php
+++ b/wp-responsive-photo-gallery.php
@@ -6828 +6828 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query($query);
```

### 🟡 SQLI — `wp-responsive-photo-gallery.php:6909` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-photo-gallery.php
+++ b/wp-responsive-photo-gallery.php
@@ -6909 +6909 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query($query);
```

### 🔵 XSS — `wp-responsive-photo-gallery.php:1153` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-photo-gallery.php
+++ b/wp-responsive-photo-gallery.php
@@ -1153 +1153 @@
+              // FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
               <img src="<?php echo $url.'images/ajax-loader.gif'?>" />
```

### 🔵 SSRF — `wp-responsive-photo-gallery.php:3049` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Both engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-photo-gallery.php
+++ b/wp-responsive-photo-gallery.php
@@ -3049 +3049 @@
-                            $output=  wp_remote_retrieve_body( wp_remote_get( $url ) ); 
+                            // FIX: wp_http_validate_url( $output ) + host allowlist before the request
+                            $output=  wp_remote_retrieve_body( wp_remote_get( $url ) );
```

### 🔵 SSRF — `wp-responsive-photo-gallery.php:3092` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Both engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-photo-gallery.php
+++ b/wp-responsive-photo-gallery.php
@@ -3092 +3092 @@
+                        // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                         $response = wp_remote_get(sanitize_text_field($_POST['url']));
```

### 🔵 XSS — `wp-responsive-photo-gallery.php:3542` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-photo-gallery.php
+++ b/wp-responsive-photo-gallery.php
@@ -3542 +3542 @@
+                      // FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
                       <img src="<?php echo $url.'images/ajax-loader.gif'?>" />
```

### ⚪ SSRF — `wp-responsive-photo-gallery.php:52` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-photo-gallery.php
+++ b/wp-responsive-photo-gallery.php
@@ -52 +52 @@
+        // FIX: wp_http_validate_url( $raw ) + host allowlist before the request
         $raw = wp_remote_retrieve_body( wp_remote_get( $url ) );
```

### ⚪ SSRF — `wp-responsive-photo-gallery.php:2653` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-photo-gallery.php
+++ b/wp-responsive-photo-gallery.php
@@ -2653 +2653 @@
+    // FIX: wp_http_validate_url( $raw ) + host allowlist before the request
     $raw = wp_remote_retrieve_body( wp_remote_get( $url ) );
```

## Cross-verified false positives

### ⚫ XSS — `wp-responsive-photo-gallery.php:1965` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-photo-gallery.php
+++ b/wp-responsive-photo-gallery.php
@@ -1965 +1965 @@
+                                        // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input type="hidden" name="imageid" id="imageid" value="<?php echo htmlentities(intval($_GET['id']),ENT_QUOTES);?>">
```

### ⚫ XSS — `wp-responsive-photo-gallery.php:5212` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-photo-gallery.php
+++ b/wp-responsive-photo-gallery.php
@@ -5212 +5212 @@
+										 // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 										 <input type="hidden" name="videoid" id="videoid" value="<?php echo (int) $_GET['id']; ?>">
```

### ⚫ XSS — `wp-responsive-photo-gallery.php:5437` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-photo-gallery.php
+++ b/wp-responsive-photo-gallery.php
@@ -5437 +5437 @@
+										 // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 										 <input type="hidden" name="imageid" id="imageid" value="<?php echo intval($_GET['id']); ?>">
```

### ⚫ XSS — `wp-responsive-photo-gallery.php:5629` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-photo-gallery.php
+++ b/wp-responsive-photo-gallery.php
@@ -5629 +5629 @@
+										 // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 										 <input type="hidden" name="linkid" id="linkid" value="<?php echo (int) $_GET['id']; ?>">
```

---

```
======================================
Round Summary

Target:          wp-responsive-photo-gallery
Version:         1.0.17
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      18  FalsePositives(x-verified): 4
Root Cause:      $rows = $wpdb->get_results ( $query ,ARRAY_A);
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
