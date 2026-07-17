# Vulnerability Scan Report — `wp-yelp-review-slider` v9.0

- Generated: 2026-07-17 08:48:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `69717e9d983659ba5d7c5621f6a3021e22c921be5b628a717210d1613c231811`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 7 |
| 🔵 inconclusive_authgated | 4 |
| ⚪ needs_review | 5 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `admin/class-wp-yelp-review-slider-admin.php:437` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-yelp-review-slider-admin.php
+++ b/admin/class-wp-yelp-review-slider-admin.php
@@ -437 +437 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $checkrow )   /* never interpolate raw */
 $checkrow = $wpdb->get_row( "SELECT id FROM ".$table_name." WHERE created_time = '$created_time'" );
```

### 🟡 SQLI — `admin/class-wp-yelp-review-slider-admin.php:735` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-yelp-review-slider-admin.php
+++ b/admin/class-wp-yelp-review-slider-admin.php
@@ -735 +735 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $reviewsrows )   /* never interpolate raw */
 $reviewsrows = $wpdb->get_results("SELECT * FROM ".$table_name."
```

### 🟡 XSS — `admin/class-wp-yelp-review-slider-admin.php:1541` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-yelp-review-slider-admin.php
+++ b/admin/class-wp-yelp-review-slider-admin.php
@@ -1541 +1541 @@
+// FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $results );
```

### 🟡 XSS — `admin/class-wp-yelp-review-slider-admin.php:1565` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-yelp-review-slider-admin.php
+++ b/admin/class-wp-yelp-review-slider-admin.php
@@ -1565 +1565 @@
+// FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $results );
```

### 🟡 XSS — `admin/class-wp-yelp-review-slider-admin.php:1572` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-yelp-review-slider-admin.php
+++ b/admin/class-wp-yelp-review-slider-admin.php
@@ -1572 +1572 @@
+// FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $results );
```

### 🟡 XSS — `admin/class-wp-yelp-review-slider-admin.php:1579` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-yelp-review-slider-admin.php
+++ b/admin/class-wp-yelp-review-slider-admin.php
@@ -1579 +1579 @@
+// FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $results );
```

### 🟡 XSS — `admin/class-wp-yelp-review-slider-admin.php:1586` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-yelp-review-slider-admin.php
+++ b/admin/class-wp-yelp-review-slider-admin.php
@@ -1586 +1586 @@
+// FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $results );
```

### 🔵 XSS — `admin/class-wp-yelp-review-slider-admin.php:534` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-yelp-review-slider-admin.php
+++ b/admin/class-wp-yelp-review-slider-admin.php
@@ -534 +534 @@
+				// FIX: esc_html( $rid )   /* or esc_attr / wp_kses_post depending on context */
 				echo $rid."-".$myaction."-".$newvalue;
```

### 🔵 XSS — `admin/class-wp-yelp-review-slider-admin.php:536` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-yelp-review-slider-admin.php
+++ b/admin/class-wp-yelp-review-slider-admin.php
@@ -536 +536 @@
+				// FIX: esc_html( $rid )   /* or esc_attr / wp_kses_post depending on context */
 				echo $rid."-".$myaction."-fail";
```

### 🔵 XSS — `admin/class-wp-yelp-review-slider-admin.php:543` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-yelp-review-slider-admin.php
+++ b/admin/class-wp-yelp-review-slider-admin.php
@@ -543 +543 @@
+				// FIX: esc_html( $rid )   /* or esc_attr / wp_kses_post depending on context */
 				echo $rid."-".$myaction."-success";
```

### 🔵 XSS — `admin/class-wp-yelp-review-slider-admin.php:545` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-yelp-review-slider-admin.php
+++ b/admin/class-wp-yelp-review-slider-admin.php
@@ -545 +545 @@
+				// FIX: esc_html( $rid )   /* or esc_attr / wp_kses_post depending on context */
 				echo $rid."-".$myaction."-fail";
```

### ⚪ XSS — `admin/partials/tabmenu.php:11` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tabmenu.php
+++ b/admin/partials/tabmenu.php
@@ -11 +11 @@
+	// FIX: esc_html( $urlwelcome )   /* or esc_attr / wp_kses_post depending on context */
 	<a href="<?php echo $urlwelcome; ?>" class="w3-bar-item w3-button <?php if($_GET['page']=='wp_yelp-welcome'){echo 'w3-greentrip';} ?>"><i class="fa fa-home"></i> <?php _e('Welcome', 'wp-yelp-reviews'); ?></a>
```

### ⚪ XSS — `admin/partials/tabmenu.php:12` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tabmenu.php
+++ b/admin/partials/tabmenu.php
@@ -12 +12 @@
+	// FIX: esc_html( $urlgetpro )   /* or esc_attr / wp_kses_post depending on context */
 	<a href="<?php echo $urlgetpro; ?>" class="w3-bar-item w3-button <?php if($_GET['page']=='wp_yelp-get_yelp'){echo 'w3-greentrip';} ?>"><i class="fa fa-search"></i> <?php _e('Get Yelp Reviews', 'wp-yelp-reviews'); ?></a>
```

### ⚪ XSS — `admin/partials/tabmenu.php:13` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tabmenu.php
+++ b/admin/partials/tabmenu.php
@@ -13 +13 @@
+	// FIX: esc_html( $urlreviewlist )   /* or esc_attr / wp_kses_post depending on context */
 	<a href="<?php echo $urlreviewlist; ?>" class="w3-bar-item w3-button <?php if($_GET['page']=='wp_yelp-reviews'){echo 'w3-greentrip';} ?>"><i class="fa fa-list"></i> <?php _e('Review List', 'wp-yelp-reviews'); ?></a>
```

### ⚪ XSS — `admin/partials/tabmenu.php:14` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tabmenu.php
+++ b/admin/partials/tabmenu.php
@@ -14 +14 @@
+	// FIX: esc_html( $urltemplateposts )   /* or esc_attr / wp_kses_post depending on context */
 	<a href="<?php echo $urltemplateposts; ?>" class="w3-bar-item w3-button <?php if($_GET['page']=='wp_yelp-templates_posts'){echo 'w3-greentrip';} ?>"><i class="fa fa-commenting-o"></i> <?php _e('Templates', 'wp-yelp-reviews'); ?></a>
```

### ⚪ XSS — `admin/partials/tabmenu.php:15` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tabmenu.php
+++ b/admin/partials/tabmenu.php
@@ -15 +15 @@
+	// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 	<a href="https://wpreviewslider.com/" target="_blank" class="goprohbtntrip w3-bar-item w3-button <?php if($_GET['page']=='wp_yelp-get_pro'){echo 'w3-greentrip';} ?>"><i class="fa fa-external-link-square" aria-hidden="true"></i> <?php _e('Get Pro Version!', 'wp-yelp-reviews'); ?></a>
```

---

```
======================================
Round Summary

Target:          wp-yelp-review-slider
Version:         9.0
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      16  FalsePositives(x-verified): 0
Root Cause:      $checkrow = $wpdb->get_row( "SELECT id FROM ".$table_name." WHERE created_time =
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
