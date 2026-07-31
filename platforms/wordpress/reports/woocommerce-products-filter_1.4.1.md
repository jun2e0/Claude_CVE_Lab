# Vulnerability Scan Report — `woocommerce-products-filter` v1.4.1

- Generated: 2026-07-31 04:05:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `821f92f6c81ad4fd352c1ed339de1d39a882b8d3281b3b24ac02294961a88572`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 42 |

> Knowledge base has 42 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🔵 CONTENT_DELETE — `ext/smart_designer/index.php:488` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wpdb_delete, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ext/smart_designer/index.php
+++ b/ext/smart_designer/index.php
@@ -488 +488 @@
+				// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 				$this->db->delete( $this->table, array( 'id' => intval( $_REQUEST['id'] ) ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `ext/by_text/index.php:74` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:woof_text_search`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_search() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['text_search_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ext/stat/index.php:118` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:woof_write_stat`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler woof_write_stat() writes option/meta/user/post (via a helper it calls), dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ext/turbo_mode/index.php:100` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:woof_turbo_mode_update_file`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_create_data_search_files() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `ext/smart_designer/index.php:346` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ext/smart_designer/index.php
+++ b/ext/smart_designer/index.php
@@ -346 +346 @@
+// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 $data = include $file;
```

### ⚫ SQLI — `ext/products_messenger/index.php:339` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unauth; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/ext/products_messenger/index.php
+++ b/ext/products_messenger/index.php
@@ -339 +339 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $products )   /* never interpolate raw */
 $products = $wpdb->get_results( $data['request'] );
```

### ⚫ XSS — `classes/helper.php:400` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/helper.php
+++ b/classes/helper.php
@@ -400 +400 @@
+						// FIX: esc_html( $_GET['post_type'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" name="post_type" value="<?php echo esc_attr( sanitize_key( $_GET['post_type'] ) ); ?>" />
```

### ⚫ XSS — `classes/helper.php:404` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/helper.php
+++ b/classes/helper.php
@@ -404 +404 @@
+						// FIX: esc_html( $_GET['product_cat'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" name="product_cat" value="<?php echo esc_attr( sanitize_key( $_GET['product_cat'] ) ); ?>" />
```

### ⚫ XSS — `classes/helper.php:408` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/helper.php
+++ b/classes/helper.php
@@ -408 +408 @@
+						// FIX: esc_html( $_GET['product_tag'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" name="product_tag" value="<?php echo esc_attr( sanitize_key( $_GET['product_tag'] ) ); ?>" />
```

### ⚫ XSS — `classes/helper.php:412` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/helper.php
+++ b/classes/helper.php
@@ -412 +412 @@
+						// FIX: esc_html( $_GET['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" name="orderby" value="<?php echo esc_attr( sanitize_key( $_GET['orderby'] ) ); ?>" />
```

### ⚫ XSS — `ext/front_builder/classes/options-layout.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ext/front_builder/classes/options-layout.php
+++ b/ext/front_builder/classes/options-layout.php
@@ -32 +32 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				die( json_encode( $this->get_options( sanitize_text_field( wp_unslash( $_REQUEST['name'] ) ) ) ) );
```

### ⚫ XSS — `ext/front_builder/classes/options-layout.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ext/front_builder/classes/options-layout.php
+++ b/ext/front_builder/classes/options-layout.php
@@ -44 +44 @@
+					// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 					die( json_encode( $this->get_options( sanitize_text_field( wp_unslash( $_REQUEST['name'] ) ) ) ) );
```

### ⚫ XSS — `ext/front_builder/classes/options-sections-layout.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ext/front_builder/classes/options-sections-layout.php
+++ b/ext/front_builder/classes/options-sections-layout.php
@@ -32 +32 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				die( json_encode( $this->get_options( sanitize_text_field( wp_unslash( $_REQUEST['name'] ) ), sanitize_key( wp_unslash( $_REQUEST['section_key'] ) ) ) ) );
```

### ⚫ XSS — `ext/front_builder/classes/options-sections-layout.php:43` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ext/front_builder/classes/options-sections-layout.php
+++ b/ext/front_builder/classes/options-sections-layout.php
@@ -43 +43 @@
+					// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 					die( json_encode( $this->get_options( sanitize_text_field( wp_unslash( $_REQUEST['name'] ) ), sanitize_key( wp_unslash( $_REQUEST['section_key'] ) ) ) ) );
```

### ⚫ XSS — `ext/front_builder/classes/options-sections.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ext/front_builder/classes/options-sections.php
+++ b/ext/front_builder/classes/options-sections.php
@@ -34 +34 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				die( json_encode( $this->get_options( sanitize_text_field( wp_unslash( $_REQUEST['name'] ) ), sanitize_key( wp_unslash( $_REQUEST['section_key'] ) ) ) ) );
```

### ⚫ XSS — `ext/front_builder/classes/options-sections.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ext/front_builder/classes/options-sections.php
+++ b/ext/front_builder/classes/options-sections.php
@@ -46 +46 @@
+					// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 					die( json_encode( $this->get_options( sanitize_text_field( wp_unslash( $_REQUEST['name'] ) ), sanitize_key( wp_unslash( $_REQUEST['section_key'] ) ) ) ) );
```

### ⚫ XSS — `ext/front_builder/classes/options.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ext/front_builder/classes/options.php
+++ b/ext/front_builder/classes/options.php
@@ -32 +32 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				die( json_encode( $this->get_options( sanitize_text_field( wp_unslash( $_REQUEST['name'] ) ) ) ) );
```

### ⚫ XSS — `ext/front_builder/classes/options.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ext/front_builder/classes/options.php
+++ b/ext/front_builder/classes/options.php
@@ -45 +45 @@
+					// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 					die( json_encode( $this->get_options( sanitize_text_field( wp_unslash( $_REQUEST['name'] ) ) ) ) );
```

### ⚫ XSS — `ext/front_builder/index.php:518` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ext/front_builder/index.php
+++ b/ext/front_builder/index.php
@@ -518 +518 @@
+					// FIX: esc_html( $_GET['max_height'] )   /* or esc_attr / wp_kses_post depending on context */
 					max-height: calc(<?php echo intval( $_GET['max_height'] ); ?>px - 30px) !important;
```

### ⚫ XSS — `ext/front_builder/index.php:545` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ext/front_builder/index.php
+++ b/ext/front_builder/index.php
@@ -545 +545 @@
+						// FIX: esc_html( $_GET['sd_id'] )   /* or esc_attr / wp_kses_post depending on context */
 						let id =<?php echo intval( $_GET['sd_id'] ); ?>;
```

### ⚫ XSS — `ext/slideout/index.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ext/slideout/index.php
+++ b/ext/slideout/index.php
@@ -65 +65 @@
+			// FIX: esc_html( $shortcode )   /* or esc_attr / wp_kses_post depending on context */
 			echo do_shortcode( wp_kses_post( wp_unslash( $shortcode ) ) );
```

### ⚫ XSS — `ext/smart_designer/classes/color.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ext/smart_designer/classes/color.php
+++ b/ext/smart_designer/classes/color.php
@@ -29 +29 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				echo json_encode( $this->gets( sanitize_key( wp_unslash( $_REQUEST['taxonomy'] ) ), true, $term_id ) );
```

### ⚫ XSS — `ext/smart_designer/classes/presets.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ext/smart_designer/classes/presets.php
+++ b/ext/smart_designer/classes/presets.php
@@ -30 +30 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				echo json_encode( $this->gets( sanitize_key( wp_unslash( $_REQUEST['type'] ) ) ) );
```

### ⚫ XSS — `ext/smart_designer/index.php:426` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ext/smart_designer/index.php
+++ b/ext/smart_designer/index.php
@@ -426 +426 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				echo json_encode( $this->create_element( sanitize_text_field( wp_unslash( $_REQUEST['title'] ) ) ) );
```

### ⚫ BROKEN_ACCESS_CONTROL — `index.php:262` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unauth-ajax:woof_draw_products`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. unauth-ajax entry 'woof_draw_products' -> woof_draw_products() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `index.php:264` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unauth-ajax:woof_redraw_woof`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. unauth-ajax entry 'woof_redraw_woof' -> woof_redraw_woof() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `ext/by_text_2/index.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unauth-ajax:woof_text_autocomplete`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. unauth-ajax handler woof_text_autocomplete() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['text_search_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `ext/front_builder/index.php:77` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:woof_form_builder_set_sd`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax set_sd() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `ext/products_messenger/index.php:93` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unauth-ajax:woof_messenger_add_subscr`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. unauth-ajax handler woof_add_subscr() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['product_messenger_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `ext/products_messenger/index.php:95` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unauth-ajax:woof_messenger_remove_subscr`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. unauth-ajax handler woof_remove_subscr() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['product_messenger_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `ext/products_messenger/index.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:woof_messenger_add_subscr`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax woof_add_subscr() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `ext/products_messenger/index.php:94` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:woof_messenger_remove_subscr`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax woof_remove_subscr() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `ext/query_save/index.php:62` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unauth-ajax:woof_save_query_check_query`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. unauth-ajax handler check_query() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['query_save_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `ext/stat/index.php:123` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:woof_stat_update_db`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax woof_stat_update_db() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `ext/front_builder/classes/additional.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unauth-ajax:woof_front_builder_update_additional`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. unauth-ajax handler update() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['front_builder_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `ext/front_builder/classes/additional.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:woof_front_builder_update_additional`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax update() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `ext/front_builder/classes/options-layout.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unauth-ajax:woof_form_builder_save_layout_options`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. unauth-ajax handler save_options() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['front_builder_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `ext/front_builder/classes/options-layout.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:woof_form_builder_save_layout_options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax save_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `ext/front_builder/classes/options-sections-layout.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unauth-ajax:woof_front_builder_save_section_layout_option`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. unauth-ajax handler save_options() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['front_builder_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `ext/front_builder/classes/options-sections-layout.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:woof_front_builder_save_section_layout_option`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax save_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `ext/front_builder/classes/options-sections.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unauth-ajax:woof_front_builder_save_section_option`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. unauth-ajax handler save_options() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['front_builder_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `ext/front_builder/classes/options-sections.php:38` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:woof_front_builder_save_section_option`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax save_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `ext/front_builder/classes/options.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unauth-ajax:woof_form_builder_save_options`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. unauth-ajax handler save_options() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['front_builder_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `ext/front_builder/classes/options.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:woof_form_builder_save_options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax save_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `ext/front_builder/classes/viewtypes.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unauth-ajax:woof_form_builder_update_viewtype`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. unauth-ajax handler update() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['front_builder_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `ext/front_builder/classes/viewtypes.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:woof_form_builder_update_viewtype`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax update() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woocommerce-products-filter
Version:         1.4.1
Finding:         content_delete via wpdb_delete
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 42
Root Cause:      $this->db->delete( $this->table, array( 'id' => intval( $_REQUEST['id'] ) ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
