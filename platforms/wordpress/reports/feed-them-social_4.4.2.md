# Vulnerability Scan Report — `feed-them-social` v4.4.2

- Generated: 2026-07-23 04:36:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d6b2ec646b2af8983e3425555c5570529b99a3308ceda5b71f0df00b9950e65e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 47 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/DebugLog.php:68` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $data)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/DebugLog.php
+++ b/includes/DebugLog.php
@@ -68 +68 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 print_r( $data, true )
```

### 🔵 XSS — `admin/cpt/access_tokens/AccessTokenOptions.php:398` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/cpt/access_tokens/AccessTokenOptions.php
+++ b/admin/cpt/access_tokens/AccessTokenOptions.php
@@ -398 +398 @@
+                    // FIX: esc_html( $data_user_name )   /* or esc_attr / wp_kses_post depending on context */
                     <?php echo $data_user_name; ?>
```

### 🔵 XSS — `includes/FeedFunctions.php:1305` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/FeedFunctions.php
+++ b/includes/FeedFunctions.php
@@ -1305 +1305 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         echo $this->dataProtection->decrypt( $access_token );
```

### ⚪ XSS — `admin/cpt/access_tokens/AccessTokenOptions.php:569` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/cpt/access_tokens/AccessTokenOptions.php
+++ b/admin/cpt/access_tokens/AccessTokenOptions.php
@@ -569 +569 @@
+                        // FIX: esc_html( $loc_data_user_name )   /* or esc_attr / wp_kses_post depending on context */
                         <div class="fb-name-wrap"><span class="fb-name"><?php echo $loc_data_user_name; ?>
```

## Cross-verified false positives

### ⚫ XSS — `admin/cpt/FeedsCPT.php:1130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/cpt/FeedsCPT.php
+++ b/admin/cpt/FeedsCPT.php
@@ -1130 +1130 @@
+                    // FIX: esc_html( $feed_id )   /* or esc_attr / wp_kses_post depending on context */
                     <input readonly="readonly" value="[feed_them_social cpt_id=<?php echo esc_html( $feed_id ); ?>]" onclick="this.select();"/>
```

### ⚫ XSS — `admin/cpt/FeedsCPT.php:1320` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/cpt/FeedsCPT.php
+++ b/admin/cpt/FeedsCPT.php
@@ -1320 +1320 @@
+                // FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="<?php echo esc_url( wp_nonce_url( 'admin.php?action=ftsDuplicatePostAsDraft&post=' . $id, basename( __FILE__ ), 'duplicate_nonce' ) ); ?>"
```

### ⚫ XSS — `admin/cpt/access_tokens/AccessTokenOptions.php:395` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/cpt/access_tokens/AccessTokenOptions.php
+++ b/admin/cpt/access_tokens/AccessTokenOptions.php
@@ -395 +395 @@
+                        // FIX: esc_html( $data_thumbnail )   /* or esc_attr / wp_kses_post depending on context */
                         <img border="0" height="50" width="50" alt="Facebook" src="<?php echo esc_url( $data_thumbnail ); ?>"/>
```

### ⚫ XSS — `admin/cpt/access_tokens/AccessTokenOptions.php:408` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/cpt/access_tokens/AccessTokenOptions.php
+++ b/admin/cpt/access_tokens/AccessTokenOptions.php
@@ -408 +408 @@
+                            // FIX: esc_html( $data_id )   /* or esc_attr / wp_kses_post depending on context */
                             <span class="fts-api-facebook-id"><?php echo esc_html( $data_id ); ?></span>
```

### ⚫ XSS — `admin/cpt/access_tokens/AccessTokenOptions.php:567` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/cpt/access_tokens/AccessTokenOptions.php
+++ b/admin/cpt/access_tokens/AccessTokenOptions.php
@@ -567 +567 @@
+                            // FIX: esc_html( $loc_data_thumbnail )   /* or esc_attr / wp_kses_post depending on context */
                             <img border="0" height="50" width="50" alt="Facebook" src="<?php echo esc_url( $loc_data_thumbnail ); ?>"/>
```

### ⚫ XSS — `admin/cpt/access_tokens/AccessTokenOptions.php:579` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/cpt/access_tokens/AccessTokenOptions.php
+++ b/admin/cpt/access_tokens/AccessTokenOptions.php
@@ -579 +579 @@
+                                // FIX: esc_html( $loc_data_id )   /* or esc_attr / wp_kses_post depending on context */
                                 <span class="fts-api-facebook-id"><?php echo esc_html( $loc_data_id ); ?></span>
```

### ⚫ XSS — `admin/cpt/access_tokens/AccessTokenOptions.php:601` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/cpt/access_tokens/AccessTokenOptions.php
+++ b/admin/cpt/access_tokens/AccessTokenOptions.php
@@ -601 +601 @@
+            // FIX: esc_html( $data_id )   /* or esc_attr / wp_kses_post depending on context */
             echo '<div id="loadMore_' . esc_attr( $data_id ) . '_location" class="fts-fb-load-more" style="background:none !Important;">' . esc_html__( 'Scroll to view more Locations', 'feed-them-instagram' ) . '</div>';
```

### ⚫ XSS — `admin/cpt/access_tokens/AccessTokenOptions.php:631` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/cpt/access_tokens/AccessTokenOptions.php
+++ b/admin/cpt/access_tokens/AccessTokenOptions.php
@@ -631 +631 @@
+                                        // FIX: esc_html( $reviews_token )   /* or esc_attr / wp_kses_post depending on context */
                                         fts_reviews_feed: "<?php echo esc_js( $reviews_token ); ?>",
```

### ⚫ XSS — `admin/cpt/access_tokens/AccessTokenOptions.php:667` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/cpt/access_tokens/AccessTokenOptions.php
+++ b/admin/cpt/access_tokens/AccessTokenOptions.php
@@ -667 +667 @@
+            // FIX: esc_html( $_REQUEST['fts_dynamic_name'] )   /* or esc_attr / wp_kses_post depending on context */
             var nextURL_<?php echo sanitize_key( sanitize_text_field( wp_unslash( $_REQUEST['fts_dynamic_name'] ) ) ); ?>= "<?php echo esc_url( $_REQUEST['next_url'] ); ?>";
```

### ⚫ XSS — `admin/cpt/access_tokens/AccessTokenOptions.php:680` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/cpt/access_tokens/AccessTokenOptions.php
+++ b/admin/cpt/access_tokens/AccessTokenOptions.php
@@ -680 +680 @@
+                // FIX: esc_html( $_GET['post'] )   /* or esc_attr / wp_kses_post depending on context */
                 var newUrl = "<?php echo esc_url_raw( admin_url( 'post.php?post=' . $_GET['post'] . '&action=edit' ) ); ?>";
```

### ⚫ XSS — `admin/cpt/access_tokens/AccessTokenOptions.php:719` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/cpt/access_tokens/AccessTokenOptions.php
+++ b/admin/cpt/access_tokens/AccessTokenOptions.php
@@ -719 +719 @@
+                    // FIX: esc_html( $reviews_token )   /* or esc_attr / wp_kses_post depending on context */
                     var fts_reviews_feed = "<?php echo esc_js( $reviews_token ); ?>";
```

### ⚫ XSS — `admin/cpt/access_tokens/AccessTokenOptions.php:747` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/cpt/access_tokens/AccessTokenOptions.php
+++ b/admin/cpt/access_tokens/AccessTokenOptions.php
@@ -747 +747 @@
+                                // FIX: esc_html( $_GET['post'] )   /* or esc_attr / wp_kses_post depending on context */
                                 var newUrl = "<?php echo esc_url_raw( admin_url( 'post.php?post=' .$_GET['post'] . '&action=edit' ) ); ?>";
```

### ⚫ XSS — `admin/cpt/access_tokens/AccessTokenOptions.php:772` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/cpt/access_tokens/AccessTokenOptions.php
+++ b/admin/cpt/access_tokens/AccessTokenOptions.php
@@ -772 +772 @@
+                            // FIX: esc_html( $_REQUEST['fts_dynamic_name'] )   /* or esc_attr / wp_kses_post depending on context */
                             if (!nextURL_<?php echo sanitize_key( sanitize_text_field( wp_unslash( $_REQUEST['fts_dynamic_name'] ) ) ); ?> || 'no more' === nextURL_<?php echo sanitize_key( sanitize_text_field( wp_unslash( $_REQUEST['fts_dynamic_name'] ) ) ); ?>) {
```

### ⚫ XSS — `includes/feeds/facebook/FacebookFeed.php:1046` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/facebook/FacebookFeed.php
+++ b/includes/feeds/facebook/FacebookFeed.php
@@ -1046 +1046 @@
+                    // FIX: esc_html( $_REQUEST['fts_dynamic_name'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<div id="loadMore_' . esc_attr( $_REQUEST['fts_dynamic_name'] ) . '" style="';
```

### ⚫ XSS — `includes/feeds/facebook/FacebookFeed.php:1739` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/facebook/FacebookFeed.php
+++ b/includes/feeds/facebook/FacebookFeed.php
@@ -1739 +1739 @@
+            // FIX: esc_html( $_REQUEST['fts_dynamic_name'] )   /* or esc_attr / wp_kses_post depending on context */
             echo 'var nextURL_' . sanitize_key( $_REQUEST['fts_dynamic_name'] ) . '= "' .  str_replace( ['"', "'"], '', $_REQUEST['next_url'] ) . '";';
```

### ⚫ XSS — `includes/feeds/facebook/FacebookFeed.php:1757` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/facebook/FacebookFeed.php
+++ b/includes/feeds/facebook/FacebookFeed.php
@@ -1757 +1757 @@
+                        // FIX: esc_html( $fts_dynamic_name )   /* or esc_attr / wp_kses_post depending on context */
                         jQuery("#loadMore_<?php echo esc_js( $fts_dynamic_name ); ?>").off().click(function () {
```

### ⚫ XSS — `includes/feeds/facebook/FacebookFeed.php:1759` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/facebook/FacebookFeed.php
+++ b/includes/feeds/facebook/FacebookFeed.php
@@ -1759 +1759 @@
+                            // FIX: esc_html( $fts_dynamic_name )   /* or esc_attr / wp_kses_post depending on context */
                             jQuery("#loadMore_<?php echo esc_js( $fts_dynamic_name ); ?>").addClass("fts-fb-spinner");
```

### ⚫ XSS — `includes/feeds/facebook/FacebookFeed.php:1760` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/facebook/FacebookFeed.php
+++ b/includes/feeds/facebook/FacebookFeed.php
@@ -1760 +1760 @@
+                            // FIX: esc_html( $fts_dynamic_name )   /* or esc_attr / wp_kses_post depending on context */
                             let button = jQuery("#loadMore_<?php echo esc_js( $fts_dynamic_name ); ?>").html("<div class='bounce1'></div><div class='bounce2'></div><div class='bounce3'></div>");
```

### ⚫ XSS — `includes/feeds/facebook/FacebookFeed.php:1763` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/facebook/FacebookFeed.php
+++ b/includes/feeds/facebook/FacebookFeed.php
@@ -1763 +1763 @@
+                            // FIX: esc_html( $fts_dynamic_name )   /* or esc_attr / wp_kses_post depending on context */
                             const fts_d_name = "<?php echo esc_js( $fts_dynamic_name ); ?>";
```

### ⚫ XSS — `includes/feeds/facebook/FacebookFeed.php:1775` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/facebook/FacebookFeed.php
+++ b/includes/feeds/facebook/FacebookFeed.php
@@ -1775 +1775 @@
+                                    // FIX: esc_html( $_REQUEST['fts_dynamic_name'] )   /* or esc_attr / wp_kses_post depending on context */
                                     next_url: nextURL_<?php echo sanitize_key( $_REQUEST['fts_dynamic_name'] ); ?>,
```

### ⚫ XSS — `includes/feeds/facebook/FacebookFeed.php:1804` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/facebook/FacebookFeed.php
+++ b/includes/feeds/facebook/FacebookFeed.php
@@ -1804 +1804 @@
+                                    // FIX: esc_html( $_REQUEST['fts_dynamic_name'] )   /* or esc_attr / wp_kses_post depending on context */
                                     if (!nextURL_<?php echo sanitize_key( $_REQUEST['fts_dynamic_name'] ); ?> || nextURL_<?php echo sanitize_key( $_REQUEST['fts_dynamic_name'] ); ?> == "no more") {
```

### ⚫ XSS — `includes/feeds/facebook/FacebookFeed.php:1818` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/facebook/FacebookFeed.php
+++ b/includes/feeds/facebook/FacebookFeed.php
@@ -1818 +1818 @@
+                                        // FIX: esc_html( $fts_dynamic_name )   /* or esc_attr / wp_kses_post depending on context */
                                         jQuery("#loadMore_<?php echo esc_js( $fts_dynamic_name ); ?>").replaceWith('<div class="fts-fb-load-more no-more-posts-fts-fb" style="max-width:<?php echo esc_attr( $facebook_loadmore_button_width ); ?>;margin:<?php echo esc_attr( $loadmore_btn_margin ); ?> auto <?php echo esc_attr( $loadmore_btn_margin ); ?>"><?php echo $no_more_text; ?></div>');
```

### ⚫ XSS — `includes/feeds/facebook/FacebookFeed.php:1820` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/facebook/FacebookFeed.php
+++ b/includes/feeds/facebook/FacebookFeed.php
@@ -1820 +1820 @@
+                                        // FIX: esc_html( $fts_dynamic_name )   /* or esc_attr / wp_kses_post depending on context */
                                         jQuery("#loadMore_<?php echo esc_js( $fts_dynamic_name ); ?>").removeAttr("id");
```

### ⚫ XSS — `includes/feeds/facebook/FacebookFeed.php:1827` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/facebook/FacebookFeed.php
+++ b/includes/feeds/facebook/FacebookFeed.php
@@ -1827 +1827 @@
+                                        // FIX: esc_html( $fts_dynamic_name )   /* or esc_attr / wp_kses_post depending on context */
                                         let result = jQuery(data).insertBefore(jQuery("#output_<?php echo esc_js( $fts_dynamic_name ); ?>"));
```

### ⚫ XSS — `includes/feeds/facebook/FacebookFeed.php:1828` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/facebook/FacebookFeed.php
+++ b/includes/feeds/facebook/FacebookFeed.php
@@ -1828 +1828 @@
+                                        // FIX: esc_html( $fts_dynamic_name )   /* or esc_attr / wp_kses_post depending on context */
                                         let result = jQuery(".feed_dynamic_<?php echo esc_js( $fts_dynamic_name ); ?>_album_photos").append(data).filter("#output_<?php echo esc_js( $fts_dynamic_name ); ?>").html();
```

### ⚫ XSS — `includes/feeds/facebook/FacebookFeed.php:1831` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/facebook/FacebookFeed.php
+++ b/includes/feeds/facebook/FacebookFeed.php
@@ -1831 +1831 @@
+                                        // FIX: esc_html( $fts_dynamic_name )   /* or esc_attr / wp_kses_post depending on context */
                                         let result = jQuery("#output_<?php echo esc_js( $fts_dynamic_name ); ?>").append(data).filter("#output_<?php echo esc_js( $fts_dynamic_name ); ?>").html();
```

### ⚫ XSS — `includes/feeds/facebook/FacebookFeed.php:1833` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/facebook/FacebookFeed.php
+++ b/includes/feeds/facebook/FacebookFeed.php
@@ -1833 +1833 @@
+                                    // FIX: esc_html( $fts_dynamic_name )   /* or esc_attr / wp_kses_post depending on context */
                                     jQuery("#output_<?php echo esc_js( $fts_dynamic_name ); ?>").html(result);
```

### ⚫ XSS — `includes/feeds/facebook/FacebookFeed.php:1834` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/facebook/FacebookFeed.php
+++ b/includes/feeds/facebook/FacebookFeed.php
@@ -1834 +1834 @@
+                                    // FIX: esc_html( $_REQUEST['fts_dynamic_name'] )   /* or esc_attr / wp_kses_post depending on context */
                                     if (!nextURL_<?php echo sanitize_key( $_REQUEST['fts_dynamic_name'] ); ?> || nextURL_<?php echo sanitize_key( $_REQUEST['fts_dynamic_name'] ); ?> === "no more") {
```

### ⚫ XSS — `includes/feeds/facebook/FacebookFeed.php:1843` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/facebook/FacebookFeed.php
+++ b/includes/feeds/facebook/FacebookFeed.php
@@ -1843 +1843 @@
+                                        // FIX: esc_html( $fts_dynamic_name )   /* or esc_attr / wp_kses_post depending on context */
                                         jQuery("#loadMore_<?php echo esc_js( $fts_dynamic_name ); ?>").replaceWith('<div class="fts-fb-load-more no-more-posts-fts-fb"><?php echo $no_more_text; ?></div>');
```

### ⚫ XSS — `includes/feeds/facebook/FacebookFeed.php:1844` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/facebook/FacebookFeed.php
+++ b/includes/feeds/facebook/FacebookFeed.php
@@ -1844 +1844 @@
+                                        // FIX: esc_html( $fts_dynamic_name )   /* or esc_attr / wp_kses_post depending on context */
                                         jQuery("#loadMore_<?php echo esc_js( $fts_dynamic_name ); ?>").removeAttr("id");
```

### ⚫ XSS — `includes/feeds/facebook/FacebookFeed.php:1849` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/facebook/FacebookFeed.php
+++ b/includes/feeds/facebook/FacebookFeed.php
@@ -1849 +1849 @@
+                                    // FIX: esc_html( $fts_dynamic_name )   /* or esc_attr / wp_kses_post depending on context */
                                     jQuery("#loadMore_<?php echo esc_js( $fts_dynamic_name ); ?>").html("<?php echo esc_html( $fb_load_more_text ); ?>");
```

### ⚫ XSS — `includes/feeds/facebook/FacebookFeed.php:1850` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/facebook/FacebookFeed.php
+++ b/includes/feeds/facebook/FacebookFeed.php
@@ -1850 +1850 @@
+                                    // FIX: esc_html( $fts_dynamic_name )   /* or esc_attr / wp_kses_post depending on context */
                                     jQuery("#loadMore_<?php echo esc_js( $fts_dynamic_name ); ?>").removeClass("fts-fb-spinner");
```

### ⚫ XSS — `includes/feeds/facebook/FacebookFeed.php:1879` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/facebook/FacebookFeed.php
+++ b/includes/feeds/facebook/FacebookFeed.php
@@ -1879 +1879 @@
+                // FIX: esc_html( $fts_dynamic_name )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<div id="output_' . esc_attr( $fts_dynamic_name ) . '" class="fts-fb-load-more-output"></div>';
```

### ⚫ XSS — `includes/feeds/facebook/FacebookFeed.php:1883` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/facebook/FacebookFeed.php
+++ b/includes/feeds/facebook/FacebookFeed.php
@@ -1883 +1883 @@
+                    // FIX: esc_html( $fts_dynamic_name )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<div id="loadMore_' . esc_attr( $fts_dynamic_name ) . '" class="fts-fb-load-more fts-fb-autoscroll-loader">Facebook</div>';
```

### ⚫ XSS — `includes/feeds/instagram/InstagramFeed.php:970` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/instagram/InstagramFeed.php
+++ b/includes/feeds/instagram/InstagramFeed.php
@@ -970 +970 @@
+                    // FIX: esc_html( $_REQUEST['fts_dynamic_name'] )   /* or esc_attr / wp_kses_post depending on context */
                     <script>var nextURL_<?php echo sanitize_key( sanitize_text_field( wp_unslash( $_REQUEST['fts_dynamic_name'] ) ) ); ?>= "<?php echo str_replace( ['"', "'"], '', $_REQUEST['next_url'] ); ?>";</script>
```

### ⚫ XSS — `includes/feeds/instagram/InstagramFeed.php:1021` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/instagram/InstagramFeed.php
+++ b/includes/feeds/instagram/InstagramFeed.php
@@ -1021 +1021 @@
+                                            // FIX: esc_html( $_REQUEST['fts_dynamic_name'] )   /* or esc_attr / wp_kses_post depending on context */
                                             if (!nextURL_<?php echo esc_js( sanitize_key( $_REQUEST['fts_dynamic_name'] ) ); ?> || 'no more' === nextURL_<?php echo esc_js( sanitize_key( $_REQUEST['fts_dynamic_name'] ) ); ?> ) {
```

### ⚫ XSS — `includes/feeds/tiktok/TiktokFeed.php:1070` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/tiktok/TiktokFeed.php
+++ b/includes/feeds/tiktok/TiktokFeed.php
@@ -1070 +1070 @@
+            // FIX: esc_html( $_REQUEST['fts_dynamic_name'] )   /* or esc_attr / wp_kses_post depending on context */
             <script>var sinceID_<?php echo sanitize_key( sanitize_text_field( wp_unslash( $_REQUEST['fts_dynamic_name'] ) ) ); ?>= "<?php echo esc_js( $_REQUEST['since_id'] ); ?>";
```

### ⚫ XSS — `includes/feeds/tiktok/TiktokFeed.php:1071` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/tiktok/TiktokFeed.php
+++ b/includes/feeds/tiktok/TiktokFeed.php
@@ -1071 +1071 @@
+                // FIX: esc_html( $_REQUEST['fts_dynamic_name'] )   /* or esc_attr / wp_kses_post depending on context */
                 var maxID_<?php echo sanitize_key( sanitize_text_field( wp_unslash( $_REQUEST['fts_dynamic_name'] ) ) ); ?>= "<?php echo esc_js( sanitize_text_field( wp_unslash( $_REQUEST['max_id'] ) ) ); ?>";
```

### ⚫ XSS — `includes/feeds/tiktok/TiktokFeed.php:1126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/tiktok/TiktokFeed.php
+++ b/includes/feeds/tiktok/TiktokFeed.php
@@ -1126 +1126 @@
+                                        // FIX: esc_html( $_REQUEST['fts_dynamic_name'] )   /* or esc_attr / wp_kses_post depending on context */
                                         if ( maxID_<?php echo sanitize_key( sanitize_text_field( wp_unslash( $_REQUEST['fts_dynamic_name'] ) ) ); ?> === 'no more') {
```

### ⚫ XSS — `includes/feeds/youtube/YoutubeFeed.php:410` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/youtube/YoutubeFeed.php
+++ b/includes/feeds/youtube/YoutubeFeed.php
@@ -410 +410 @@
+                // FIX: esc_html( $_REQUEST['fts_dynamic_name'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<div id="fts-yt-' . esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['fts_dynamic_name'] ) ) ) . '" class="' . esc_attr( $thumbgallery_class_master . 'fts-master-youtube-wrap fts-yt-videogroup fts-yt-user-' . esc_attr( $youtube_name ) . ' fts-yt-vids-in-row' . esc_attr( $saved_feed_options['youtube_columns'] ) ) . '">';
```

### ⚫ XSS — `includes/feeds/youtube/YoutubeFeed.php:411` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/youtube/YoutubeFeed.php
+++ b/includes/feeds/youtube/YoutubeFeed.php
@@ -411 +411 @@
+                // FIX: esc_html( $_REQUEST['fts_dynamic_name'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<div id="fts-yt-videolist-' . esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['fts_dynamic_name'] ) ) ) . '" class="fts-yt-videolist">';
```

### ⚫ XSS — `includes/feeds/youtube/YoutubeFeed.php:577` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/youtube/YoutubeFeed.php
+++ b/includes/feeds/youtube/YoutubeFeed.php
@@ -577 +577 @@
+                                // FIX: esc_html( $_REQUEST['fts_dynamic_name'] )   /* or esc_attr / wp_kses_post depending on context */
                                 echo '<div class="entriestitle fts-youtube-popup fts-facebook-popup"><div class="fts-master-youtube-wrap-close fts-yt-close-' . esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['fts_dynamic_name'] ) ) ) . '"></div>';
```

### ⚫ XSS — `includes/feeds/youtube/YoutubeFeed.php:614` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/youtube/YoutubeFeed.php
+++ b/includes/feeds/youtube/YoutubeFeed.php
@@ -614 +614 @@
+                                // FIX: esc_html( $_REQUEST['fts_dynamic_name'] )   /* or esc_attr / wp_kses_post depending on context */
                                 echo '<div class="entriestitle fts-youtube-popup fts-facebook-popup"><div class="fts-master-youtube-wrap-close fts-yt-close-' . esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['fts_dynamic_name'] ) ) ) . '"></div>';
```

### ⚫ XSS — `includes/feeds/youtube/YoutubeFeed.php:676` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/youtube/YoutubeFeed.php
+++ b/includes/feeds/youtube/YoutubeFeed.php
@@ -676 +676 @@
+                        // FIX: esc_html( $_REQUEST['fts_dynamic_name'] )   /* or esc_attr / wp_kses_post depending on context */
                         var nextURL_<?php echo sanitize_key( sanitize_text_field( wp_unslash( $_REQUEST['fts_dynamic_name'] ) ) ) ?>= "<?php echo  str_replace( ['"', "'"], '', $_REQUEST['next_url'] ); ?>";
```

### ⚫ XSS — `includes/feeds/youtube/YoutubeFeed.php:742` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/youtube/YoutubeFeed.php
+++ b/includes/feeds/youtube/YoutubeFeed.php
@@ -742 +742 @@
+                                    // FIX: esc_html( $_REQUEST['fts_dynamic_name'] )   /* or esc_attr / wp_kses_post depending on context */
                                     if( !nextURL_<?php echo sanitize_key( sanitize_text_field( wp_unslash( $_REQUEST['fts_dynamic_name'] ) ) ) ?> ||  "no more" === nextURL_<?php echo sanitize_key( sanitize_text_field( wp_unslash( $_REQUEST['fts_dynamic_name'] ) ) ) ?> ){
```

### ⚫ XSS — `includes/feeds/youtube/YoutubeFeed.php:789` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/youtube/YoutubeFeed.php
+++ b/includes/feeds/youtube/YoutubeFeed.php
@@ -789 +789 @@
+                    // FIX: esc_html( $_REQUEST['fts_dynamic_name'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo '  jQuery("#fts-yt-' . esc_js( sanitize_text_field( wp_unslash( $_REQUEST['fts_dynamic_name'] ) ) ) . '").unbind().on("click", ".slicker-youtube-placeholder", function(event) {
```

### ⚫ XSS — `includes/feeds/youtube/YoutubeFeed.php:843` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/feeds/youtube/YoutubeFeed.php
+++ b/includes/feeds/youtube/YoutubeFeed.php
@@ -843 +843 @@
+                    // FIX: esc_html( $_REQUEST['fts_dynamic_name'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<div id="loadMore_' . esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['fts_dynamic_name'] ) ) ) . '" style="';
```

---

```
======================================
Round Summary

Target:          feed-them-social
Version:         4.4.2
Finding:         xss via print_r
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 47
Root Cause:      print_r( $data, true )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
