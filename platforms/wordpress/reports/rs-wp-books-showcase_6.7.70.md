# Vulnerability Scan Report — `rs-wp-books-showcase` v6.7.70

- Generated: 2026-07-27 09:37:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `eef16e7928ffef4b455e3d20c8372331159f062bfd7f8943003b6eadfd749f2d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟠 LFI — `review-system/import-reviews.php:98` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/review-system/import-reviews.php
+++ b/review-system/import-reviews.php
@@ -98 +98 @@
+    // FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
     if (($handle = fopen($file, 'r')) !== false) {
```

### 🟢 XSS — `review-system/review-admin.php:31` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/review-system/review-admin.php
+++ b/review-system/review-admin.php
@@ -31 +31 @@
+// FIX: esc_html( $review_book_id )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo get_the_permalink($review_book_id);?>"><?php echo get_the_title( $review_book_id );?></a>
```

### ⚪ XSS — `frontend/shortcodes/authors-shortcode.php:35` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/frontend/shortcodes/authors-shortcode.php
+++ b/frontend/shortcodes/authors-shortcode.php
@@ -35 +35 @@
+            // FIX: esc_html( $atts )   /* or esc_attr / wp_kses_post depending on context */
             <?php echo rswpbs_get_authors_html($atts, 0, ''); ?>
```

### ⚪ XSS — `frontend/shortcodes/authors-shortcode.php:47` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/frontend/shortcodes/authors-shortcode.php
+++ b/frontend/shortcodes/authors-shortcode.php
@@ -47 +47 @@
+        // FIX: esc_html( $atts['authors_per_page'] )   /* or esc_attr / wp_kses_post depending on context */
         var offset = <?php echo $atts['authors_per_page']; ?>;
```

### ⚪ XSS — `frontend/shortcodes/authors-shortcode.php:48` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/frontend/shortcodes/authors-shortcode.php
+++ b/frontend/shortcodes/authors-shortcode.php
@@ -48 +48 @@
+        // FIX: esc_html( $atts['authors_per_page'] )   /* or esc_attr / wp_kses_post depending on context */
         var perPage = <?php echo $atts['authors_per_page']; ?>;
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/setup-book-gallery-page/setup-book-gallery-page.php:80` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rswpbs_dismiss_setup_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax rswpbs_dismiss_setup_notice_handler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `review-system/review-form.php:100` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rswpbs_submit_review_form`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler rswpbs_submit_review_form() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['rswpbs_submit_review'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `review-system/review-form.php:101` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rswpbs_submit_review_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax rswpbs_submit_review_form() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `frontend/shortcodes/authors-shortcode.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/shortcodes/authors-shortcode.php
+++ b/frontend/shortcodes/authors-shortcode.php
@@ -20 +20 @@
+         // FIX: esc_html( $atts['authors_per_row'] )   /* or esc_attr / wp_kses_post depending on context */
          data-per-row="<?php echo esc_attr($atts['authors_per_row']); ?>"
```

### ⚫ XSS — `frontend/shortcodes/authors-shortcode.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/shortcodes/authors-shortcode.php
+++ b/frontend/shortcodes/authors-shortcode.php
@@ -21 +21 @@
+         // FIX: esc_html( $atts['show_description'] )   /* or esc_attr / wp_kses_post depending on context */
          data-show-desc="<?php echo esc_attr($atts['show_description']); ?>"
```

### ⚫ XSS — `frontend/shortcodes/authors-shortcode.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/shortcodes/authors-shortcode.php
+++ b/frontend/shortcodes/authors-shortcode.php
@@ -22 +22 @@
+         // FIX: esc_html( $atts['show_book_count'] )   /* or esc_attr / wp_kses_post depending on context */
          data-show-count="<?php echo esc_attr($atts['show_book_count']); ?>"
```

### ⚫ XSS — `frontend/shortcodes/authors-shortcode.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/shortcodes/authors-shortcode.php
+++ b/frontend/shortcodes/authors-shortcode.php
@@ -23 +23 @@
+         // FIX: esc_html( $atts['authors_per_page'] )   /* or esc_attr / wp_kses_post depending on context */
          data-per-page="<?php echo esc_attr($atts['authors_per_page']); ?>">
```

### ⚫ XSS — `frontend/shortcodes/authors-shortcode.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/shortcodes/authors-shortcode.php
+++ b/frontend/shortcodes/authors-shortcode.php
@@ -49 +49 @@
+        // FIX: esc_html( $atts )   /* or esc_attr / wp_kses_post depending on context */
         var atts = <?php echo json_encode($atts); ?>; // Fixed the atts variable declaration
```

### ⚫ XSS — `includes/import-books-from-csv/import-books-from-csv-menu-page.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/import-books-from-csv/import-books-from-csv-menu-page.php
+++ b/includes/import-books-from-csv/import-books-from-csv-menu-page.php
@@ -25 +25 @@
+            // FIX: esc_html( $_GET['imported'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<div class="notice notice-success is-dismissible"><p>' . esc_html($_GET['imported'] . ' books have been imported successfully!') . '</p></div>';
```

### ⚫ XSS — `includes/import-books-from-json/import-books-from-json-menu-page.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/import-books-from-json/import-books-from-json-menu-page.php
+++ b/includes/import-books-from-json/import-books-from-json-menu-page.php
@@ -30 +30 @@
+        // FIX: esc_html( $_GET['import_error'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<div class="notice notice-error"><p>' . esc_html( $_GET['import_error'] ) . '</p></div>';
```

### ⚫ XSS — `includes/import-books-from-json/import-books-from-json-menu-page.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/import-books-from-json/import-books-from-json-menu-page.php
+++ b/includes/import-books-from-json/import-books-from-json-menu-page.php
@@ -33 +33 @@
+        // FIX: esc_html( $_GET['import_success'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<div class="notice notice-success"><p>' . esc_html( $_GET['import_success'] ) . '</p></div>';
```

---

```
======================================
Round Summary

Target:          rs-wp-books-showcase
Version:         6.7.70
Finding:         lfi via fopen
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 8
Root Cause:      if (($handle = fopen($file, 'r')) !== false) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
