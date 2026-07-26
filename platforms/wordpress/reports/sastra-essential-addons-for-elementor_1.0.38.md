# Vulnerability Scan Report — `sastra-essential-addons-for-elementor` v1.0.38

- Generated: 2026-07-26 03:22:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `efd0c44ccfaa2cd333828e60f33c9c4b5162af9632c2db1d65733d22476ddcb6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🟣 authz_review | 19 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟠 SSRF — `inc/classes/functions.php:3721` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/inc/classes/functions.php
+++ b/inc/classes/functions.php
@@ -3721 +3721 @@
+        // FIX: wp_http_validate_url( $theme_request ) + host allowlist before the request
         $theme_request = wp_remote_get(add_query_arg($req_params,$api_url), $options);
```

### 🟡 SSRF — `inc/admin/import/classes/class-tmpcoder-plugin-importer.php:105` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/import/classes/class-tmpcoder-plugin-importer.php
+++ b/inc/admin/import/classes/class-tmpcoder-plugin-importer.php
@@ -105 +105 @@
+// FIX: wp_http_validate_url( $theme_request ) + host allowlist before the request
 $theme_request = wp_remote_get(add_query_arg($req_params,TMPCODER_UPDATES_URL), $options);
```

### 🟡 XSS — `inc/traits/ajax-handler.php:241` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/traits/ajax-handler.php
+++ b/inc/traits/ajax-handler.php
@@ -241 +241 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo $response;
```

### 🟡 XSS — `inc/traits/ajax-handler.php:744` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/traits/ajax-handler.php
+++ b/inc/traits/ajax-handler.php
@@ -744 +744 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html;
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/import/importers/wxr-importer/class-tmpcoder-plugin-wxr-importer.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tmpcoder-plugin-wxr-import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax sse_import() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/modules/tmpcoder-post-likes.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tmpcoder_likes_init`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax tmpcoder_likes_init() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/wizard/wizard-ajax-api.php:1210` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tmpcoder_get_required_plugins_func`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax tmpcoder_get_required_plugins_func() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/woocommerce/classes/add-remove-from-compare.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:add_to_compare`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler add_to_compare() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['spexo-addons'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/woocommerce/classes/add-remove-from-compare.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:remove_from_compare`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler remove_from_compare() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['spexo-addons'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/woocommerce/classes/add-remove-from-compare.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:add_to_compare`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax add_to_compare() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/woocommerce/classes/add-remove-from-compare.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:remove_from_compare`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax remove_from_compare() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/woocommerce/classes/add-remove-from-wishlist.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:add_to_wishlist`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler add_to_wishlist() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['spexo-addons'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/woocommerce/classes/add-remove-from-wishlist.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:remove_from_wishlist`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler remove_from_wishlist() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['spexo-addons'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/woocommerce/classes/add-remove-from-wishlist.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:add_to_wishlist`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax add_to_wishlist() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/woocommerce/classes/add-remove-from-wishlist.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:remove_from_wishlist`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax remove_from_wishlist() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/woocommerce/classes/check-product-in-wc.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:check_product_in_wishlist`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler check_product_in_wishlist() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['spexo-addons'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/woocommerce/classes/check-product-in-wc.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:check_product_in_compare`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler check_product_in_compare() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['spexo-addons'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/woocommerce/classes/check-product-in-wc.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:check_product_in_wishlist_grid`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler check_product_in_wishlist_grid() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['spexo-addons'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/woocommerce/classes/check-product-in-wc.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:check_product_in_compare_grid`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler check_product_in_compare_grid() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['spexo-addons'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/woocommerce/classes/count-wishlist-compare-items.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:count_wishlist_items`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler count_wishlist_items() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['spexo-addons'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/woocommerce/classes/count-wishlist-compare-items.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:count_compare_items`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler count_compare_items() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['spexo-addons'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/woocommerce/classes/update-mini-compare.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:update_mini_compare`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler update_mini_compare() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['spexo-addons'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/woocommerce/classes/update-mini-wishlist.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:update_mini_wishlist`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler update_mini_wishlist() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['spexo-addons'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `inc/admin/import/classes/class-tmpcoder-plugin-importer.php:258` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/import/classes/class-tmpcoder-plugin-importer.php
+++ b/inc/admin/import/classes/class-tmpcoder-plugin-importer.php
@@ -258 +258 @@
+// FIX: wp_http_validate_url( $zip_response ) + host allowlist before the request
 $zip_response = wp_remote_get($zip_request,['user-agent' => 'templatescoder-user-agent']);
```

### ⚫ SSRF — `inc/classes/functions.php:1372` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/classes/functions.php
+++ b/inc/classes/functions.php
@@ -1372 +1372 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_post( $api_url, $api_args );
```

### ⚫ XSS — `inc/modules/ajax-search.php:130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/modules/ajax-search.php
+++ b/inc/modules/ajax-search.php
@@ -130 +130 @@
+                            // FIX: esc_html( $_POST['tmpcoder_ajax_search_link_target'] )   /* or esc_attr / wp_kses_post depending on context */
                             echo '<a class="tmpcoder-ajax-img-wrap" target="'. esc_attr(isset($_POST['tmpcoder_ajax_search_link_target']) ? sanitize_text_field(wp_unslash($_POST['tmpcoder_ajax_search_link_target'])) : '') .'" href="'. esc_url(get_the_permalink()).'">'.  wp_kses($post_thumb, array(
```

### ⚫ XSS — `inc/modules/ajax-search.php:141` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/modules/ajax-search.php
+++ b/inc/modules/ajax-search.php
@@ -141 +141 @@
+                            // FIX: esc_html( $_POST['tmpcoder_ajax_search_link_target'] )   /* or esc_attr / wp_kses_post depending on context */
                             echo '<a class="tmpcoder-ajax-img-wrap" target="'. esc_attr(isset($_POST['tmpcoder_ajax_search_link_target']) ? sanitize_text_field(wp_unslash($_POST['tmpcoder_ajax_search_link_target'])) : '') .'" href='. esc_url( get_the_permalink() ) .'><img src='.esc_url(Utils::get_placeholder_image_src()).'></a>';
```

### ⚫ XSS — `inc/modules/ajax-search.php:145` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/modules/ajax-search.php
+++ b/inc/modules/ajax-search.php
@@ -145 +145 @@
+                        // FIX: esc_html( $_POST['tmpcoder_ajax_search_link_target'] )   /* or esc_attr / wp_kses_post depending on context */
                         <a target="<?php echo esc_attr(isset($_POST['tmpcoder_ajax_search_link_target']) ? sanitize_text_field(wp_unslash($_POST['tmpcoder_ajax_search_link_target'])) : '' ) ?>" class="tmpcoder-ajax-title" href="<?php echo esc_url( the_permalink() ); ?>"><?php the_title();?></a>
```

### ⚫ XSS — `inc/modules/ajax-search.php:148` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/modules/ajax-search.php
+++ b/inc/modules/ajax-search.php
@@ -148 +148 @@
+                            // FIX: esc_html( $_POST['tmpcoder_ajax_search_link_target'] )   /* or esc_attr / wp_kses_post depending on context */
                             <p class="tmpcoder-ajax-desc"><a target="<?php echo esc_attr(isset($_POST['tmpcoder_ajax_search_link_target']) ? sanitize_text_field(wp_unslash($_POST['tmpcoder_ajax_search_link_target'])) : '') ?>" href="<?php echo esc_url( the_permalink() ); ?>"><?php echo esc_html(wp_trim_words(get_the_content(), ( isset($_POST['tmpcoder_number_of_words']) ? sanitize_text_field(wp_unslash($_POST['tmpcoder_number_of_words'])) : 10 ) )); ?></a></p>
```

### ⚫ XSS — `inc/modules/ajax-search.php:152` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/modules/ajax-search.php
+++ b/inc/modules/ajax-search.php
@@ -152 +152 @@
+                            // FIX: esc_html( $_POST['tmpcoder_ajax_search_link_target'] )   /* or esc_attr / wp_kses_post depending on context */
                             <a target="<?php echo esc_attr( isset($_POST['tmpcoder_ajax_search_link_target']) ? sanitize_text_field(wp_unslash($_POST['tmpcoder_ajax_search_link_target'])) : '') ?>" class="tmpcoder-view-result" href="<?php echo esc_url( the_permalink() ); ?>"><?php echo esc_html( isset($_POST['tmpcoder_view_result_text']) ? sanitize_text_field(wp_unslash($_POST['tmpcoder_view_result_text'])) : '' ); ?></a>
```

### ⚫ XSS — `inc/modules/ajax-search.php:165` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/modules/ajax-search.php
+++ b/inc/modules/ajax-search.php
@@ -165 +165 @@
+                // FIX: esc_html( $_POST['tmpcoder_no_results'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<p class="tmpcoder-no-results">'. esc_html( isset($_POST['tmpcoder_no_results']) ? sanitize_text_field(wp_unslash($_POST['tmpcoder_no_results'])) : '' ) .'</p>';
```

---

```
======================================
Round Summary

Target:          sastra-essential-addons-for-elementor
Version:         1.0.38
Finding:         ssrf via wp_remote
Status:          likely_true_positive
Candidates:      23  FalsePositives(x-verified): 8
Root Cause:      $theme_request = wp_remote_get(add_query_arg($req_params,$api_url), $options);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
