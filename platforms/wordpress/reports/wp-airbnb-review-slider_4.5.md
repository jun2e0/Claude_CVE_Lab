# Vulnerability Scan Report — `wp-airbnb-review-slider` v4.5

- Generated: 2026-07-17 08:47:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `12e0f816d17ab91bdd6d30d0decad3ecb168952fb2ea5cb0bdd92905354c3531`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🔵 inconclusive_authgated | 4 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `admin/class-wp-airbnb-review-slider-admin.php:388` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-airbnb-review-slider-admin.php
+++ b/admin/class-wp-airbnb-review-slider-admin.php
@@ -388 +388 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $checkrow )   /* never interpolate raw */
 $checkrow = $wpdb->get_row( "SELECT id FROM ".$table_name." WHERE rating = '$rating'" );
```

### 🟡 SQLI — `admin/class-wp-airbnb-review-slider-admin.php:599` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-airbnb-review-slider-admin.php
+++ b/admin/class-wp-airbnb-review-slider-admin.php
@@ -599 +599 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $reviewsrows )   /* never interpolate raw */
 $reviewsrows = $wpdb->get_results("SELECT * FROM ".$table_name."
```

### 🟡 XSS — `admin/partials/review_list.php:202` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/partials/review_list.php
+++ b/admin/partials/review_list.php
@@ -202 +202 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html;
```

### 🔵 XSS — `admin/class-wp-airbnb-review-slider-admin.php:485` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-airbnb-review-slider-admin.php
+++ b/admin/class-wp-airbnb-review-slider-admin.php
@@ -485 +485 @@
+				// FIX: esc_html( $rid )   /* or esc_attr / wp_kses_post depending on context */
 				echo $rid."-".$myaction."-".$newvalue;
```

### 🔵 XSS — `admin/class-wp-airbnb-review-slider-admin.php:487` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-airbnb-review-slider-admin.php
+++ b/admin/class-wp-airbnb-review-slider-admin.php
@@ -487 +487 @@
+				// FIX: esc_html( $rid )   /* or esc_attr / wp_kses_post depending on context */
 				echo $rid."-".$myaction."-fail";
```

### 🔵 XSS — `admin/class-wp-airbnb-review-slider-admin.php:494` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-airbnb-review-slider-admin.php
+++ b/admin/class-wp-airbnb-review-slider-admin.php
@@ -494 +494 @@
+				// FIX: esc_html( $rid )   /* or esc_attr / wp_kses_post depending on context */
 				echo $rid."-".$myaction."-success";
```

### 🔵 XSS — `admin/class-wp-airbnb-review-slider-admin.php:496` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-airbnb-review-slider-admin.php
+++ b/admin/class-wp-airbnb-review-slider-admin.php
@@ -496 +496 @@
+				// FIX: esc_html( $rid )   /* or esc_attr / wp_kses_post depending on context */
 				echo $rid."-".$myaction."-fail";
```

### ⚪ XSS — `admin/partials/tabmenu.php:10` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tabmenu.php
+++ b/admin/partials/tabmenu.php
@@ -10 +10 @@
+	// FIX: esc_html( $urlwelcome )   /* or esc_attr / wp_kses_post depending on context */
 	<a href="<?php echo $urlwelcome; ?>" class="w3-bar-item w3-button <?php if ( isset( $_GET['page'] ) && $_GET['page'] === 'wp_airbnb-welcome' ) { echo 'w3-greentrip'; } ?>"><i class="fa fa-home"></i> <?php _e( 'Welcome', 'wp-airbnb-review-slider' ); ?></a>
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
+	// FIX: esc_html( $urlgetairbnb )   /* or esc_attr / wp_kses_post depending on context */
 	<a href="<?php echo $urlgetairbnb; ?>" class="w3-bar-item w3-button <?php if ( isset( $_GET['page'] ) && $_GET['page'] === 'wp_airbnb-get_airbnb' ) { echo 'w3-greentrip'; } ?>"><i class="fa fa-search"></i> <?php _e( 'Get Airbnb Reviews', 'wp-airbnb-review-slider' ); ?></a>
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
+	// FIX: esc_html( $urlreviewlist )   /* or esc_attr / wp_kses_post depending on context */
 	<a href="<?php echo $urlreviewlist; ?>" class="w3-bar-item w3-button <?php if ( isset( $_GET['page'] ) && $_GET['page'] === 'wp_airbnb-reviews' ) { echo 'w3-greentrip'; } ?>"><i class="fa fa-list"></i> <?php _e( 'Review List', 'wp-airbnb-review-slider' ); ?></a>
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
+	// FIX: esc_html( $urltemplateposts )   /* or esc_attr / wp_kses_post depending on context */
 	<a href="<?php echo $urltemplateposts; ?>" class="w3-bar-item w3-button <?php if ( isset( $_GET['page'] ) && $_GET['page'] === 'wp_airbnb-templates_posts' ) { echo 'w3-greentrip'; } ?>"><i class="fa fa-commenting-o"></i> <?php _e( 'Templates', 'wp-airbnb-review-slider' ); ?></a>
```

## Cross-verified false positives

### ⚫ XSS — `admin/partials/review_list.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/review_list.php
+++ b/admin/partials/review_list.php
@@ -40 +40 @@
+	// FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
 	<a id="wpairbnb_removeallbtn" data-sec="<?php echo esc_attr( $nonce ); ?>" class="button dashicons-before dashicons-no"><?php _e('Remove All Reviews', 'wp-airbnb-review-slider'); ?></a>
```

---

```
======================================
Round Summary

Target:          wp-airbnb-review-slider
Version:         4.5
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      11  FalsePositives(x-verified): 1
Root Cause:      $checkrow = $wpdb->get_row( "SELECT id FROM ".$table_name." WHERE rating = '$rat
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
