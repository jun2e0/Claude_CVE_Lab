# Vulnerability Scan Report — `wp-responsive-thumbnail-slider` v1.0

- Generated: 2026-07-26 02:50:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9bf3db14a668308de5897620e0e7f3853a3bee1bedf22d9abb2424da1068fa70`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 8 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `wp-responsive-images-thumbnail-slider.php:975` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-images-thumbnail-slider.php
+++ b/wp-responsive-images-thumbnail-slider.php
@@ -975 +975 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query($query);
```

### 🟡 SQLI — `wp-responsive-images-thumbnail-slider.php:1058` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-images-thumbnail-slider.php
+++ b/wp-responsive-images-thumbnail-slider.php
@@ -1058 +1058 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query($query);
```

### 🟡 SQLI — `wp-responsive-images-thumbnail-slider.php:1098` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-images-thumbnail-slider.php
+++ b/wp-responsive-images-thumbnail-slider.php
@@ -1098 +1098 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $myrow )   /* never interpolate raw */
 $myrow  = $wpdb->get_row($query);
```

### 🟡 XSS — `wp-responsive-images-thumbnail-slider.php:1132` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-images-thumbnail-slider.php
+++ b/wp-responsive-images-thumbnail-slider.php
@@ -1132 +1132 @@
+// FIX: esc_html( $baseurl )   /* or esc_attr / wp_kses_post depending on context */
 <div><b>Current Image : </b><a id="currImg" href="<?php echo $baseurl;?><?php echo $image_name; ?>" target="_new"><?php echo $image_name; ?></a></div>
```

### 🟡 XSS — `wp-responsive-images-thumbnail-slider.php:1256` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-images-thumbnail-slider.php
+++ b/wp-responsive-images-thumbnail-slider.php
@@ -1256 +1256 @@
+// FIX: esc_html( $title )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" id="imagetitle"  size="30" name="imagetitle" value="<?php echo $title;?>">
```

### 🟡 XSS — `wp-responsive-images-thumbnail-slider.php:1266` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-images-thumbnail-slider.php
+++ b/wp-responsive-images-thumbnail-slider.php
@@ -1266 +1266 @@
+// FIX: esc_html( $image_link )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" id="imageurl" class="url"   size="30" name="imageurl" value="<?php echo $image_link; ?>">
```

### 🟡 SQLI — `wp-responsive-images-thumbnail-slider.php:1446` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-images-thumbnail-slider.php
+++ b/wp-responsive-images-thumbnail-slider.php
@@ -1446 +1446 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $myrow )   /* never interpolate raw */
 $myrow  = $wpdb->get_row($query);
```

### 🟡 SQLI — `wp-responsive-images-thumbnail-slider.php:1457` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-images-thumbnail-slider.php
+++ b/wp-responsive-images-thumbnail-slider.php
@@ -1457 +1457 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query($query);
```

### 🔵 XSS — `wp-responsive-images-thumbnail-slider.php:1275` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp-responsive-images-thumbnail-slider.php
+++ b/wp-responsive-images-thumbnail-slider.php
@@ -1275 +1275 @@
+                               // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                                <input type="hidden" name="imageid" id="imageid" value="<?php echo $_GET['id'];?>">
```

---

```
======================================
Round Summary

Target:          wp-responsive-thumbnail-slider
Version:         1.0
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      9  FalsePositives(x-verified): 0
Root Cause:      $wpdb->query($query);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
