# Vulnerability Scan Report — `wp-meta-data-filter-and-taxonomy-filter` v1.3.9

- Generated: 2026-09-01 05:24:03Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `12d6b26697347bd515ad081ded235215475c7810dc187f3e05d97ba16057113a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 33 |

> Knowledge base has 36 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `ext/mdf_posts_messenger/mdf_posts_messenger.php:50` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mdf_posts_messenger_add_subscr`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax mdf_add_subscr() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ext/mdf_posts_messenger/mdf_posts_messenger.php:52` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mdf_posts_messenger_remove_subscr`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax mdf_remove_subscr() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `ext/mdf_posts_messenger/mdf_posts_messenger.php:154` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler mdf_add_subscr is [PUBLIC | HIGH] with guard=mdf_posts_messenger and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `ext/mdf_stat/index.php:1012` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/ext/mdf_stat/index.php
+++ b/ext/mdf_stat/index.php
@@ -1012 +1012 @@
+            // FIX: esc_html( $post_type )   /* or esc_attr / wp_kses_post depending on context */
             die(self::draw_tax_and_meta_var($post_type));
```

### ⚫ SQLI — `ext/helper.php:365` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ext/helper.php
+++ b/ext/helper.php
@@ -365 +365 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 return $wpdb->get_row($sql);
```

### ⚫ SQLI — `ext/utilities.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ext/utilities.php
+++ b/ext/utilities.php
@@ -13 +13 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $posts )   /* never interpolate raw */
 $posts = $wpdb->get_results("SELECT ID from {$wpdb->posts} WHERE post_type='{$post_type}'");
```

### ⚫ SQLI — `index.php:1762` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -1762 +1762 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results($sql, ARRAY_N);
```

### ⚫ SQLI — `index.php:1791` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -1791 +1791 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query(MDTF_HELPER::mdf_prepare("UPDATE $wpdb->postmeta SET meta_key = %s WHERE meta_key = %s", $data_sql));
```

### ⚫ RCE — `core.php:293` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $data)]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/core.php
+++ b/core.php
@@ -293 +293 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
 @extract($data);
```

### ⚫ RCE — `core.php:303` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $data)]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/core.php
+++ b/core.php
@@ -303 +303 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
 @extract($data);
```

### ⚫ XSS — `ext/marketing.php:180` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ext/marketing.php
+++ b/ext/marketing.php
@@ -180 +180 @@
+// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 echo '/' . get_post_meta($post->ID, 'mdf_link_seo_suffix', TRUE);
```

### ⚫ SQLI — `index.php:917` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** auth, nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 3 engines agree input reaches wpdb->get_results, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -917 +917 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $posts )   /* never interpolate raw */
             $posts = $wpdb->get_results("SELECT ID from {$wpdb->posts} WHERE post_type='{$mass_filter_slug}'");
```

### ⚫ XSS — `classes/shortcodes.php:341` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/shortcodes.php
+++ b/classes/shortcodes.php
@@ -341 +341 @@
+        // FIX: esc_html( $_REQUEST['shortcode_id'] )   /* or esc_attr / wp_kses_post depending on context */
         echo(do_shortcode('[mdf_search_form id="' . (int) $_REQUEST['shortcode_id'] . '"]'));
```

### ⚫ XSS — `index.php:460` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -460 +460 @@
+                    // FIX: esc_html( $_REQUEST['meta_data_filter_found_posts'] )   /* or esc_attr / wp_kses_post depending on context */
                     var mdf_found_totally =<?php echo(isset($_REQUEST['meta_data_filter_found_posts']) ? intval($_REQUEST['meta_data_filter_found_posts']) : 0); ?>;
```

### ⚫ XSS — `index.php:462` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -462 +462 @@
+                    // FIX: esc_html( $_REQUEST['meta_data_filter_count'] )   /* or esc_attr / wp_kses_post depending on context */
                     var mdf_found_totally =<?php echo(isset($_REQUEST['meta_data_filter_count']) ? intval($_REQUEST['meta_data_filter_count']) : 0); ?>;
```

### ⚫ XSS — `index.php:475` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -475 +475 @@
+                // FIX: esc_html( $_REQUEST['meta_data_filter_found_posts'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo (int) $_REQUEST['meta_data_filter_found_posts'];
```

### ⚫ XSS — `index.php:961` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -961 +961 @@
+            // FIX: esc_html( $_REQUEST['field_name'] )   /* or esc_attr / wp_kses_post depending on context */
             <li><select class="widefat mdf_delete_filter_item_select" name="<?php echo esc_attr($_REQUEST['field_name']) ?>[]">
```

### ⚫ XSS — `index.php:991` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -991 +991 @@
+            // FIX: esc_html( $_REQUEST['tax_name'] )   /* or esc_attr / wp_kses_post depending on context */
             printf(esc_html__('No term are created for %s', 'meta-data-filter'), sanitize_text_field($_REQUEST['tax_name']));
```

### ⚫ XSS — `js/js_vars.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/js/js_vars.php
+++ b/js/js_vars.php
@@ -99 +99 @@
+            // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
             echo esc_url_raw($_SERVER['REQUEST_URI']);
```

### ⚫ XSS — `js/js_vars.php:105` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/js/js_vars.php
+++ b/js/js_vars.php
@@ -105 +105 @@
+    // FIX: esc_html( $_GET['order'] )   /* or esc_attr / wp_kses_post depending on context */
     var mdf_sort_order = "<?php echo esc_html(isset($_GET['order']) ? MetaDataFilterCore::escape($_GET['order']) : self::$default_order) ?>";
```

### ⚫ XSS — `js/js_vars.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/js/js_vars.php
+++ b/js/js_vars.php
@@ -106 +106 @@
+    // FIX: esc_html( $_GET['order_by'] )   /* or esc_attr / wp_kses_post depending on context */
     var mdf_order_by = "<?php echo esc_html(isset($_GET['order_by']) ? MetaDataFilterCore::escape($_GET['order_by']) : self::$default_order_by) ?>";
```

### ⚫ XSS — `views/shortcode/do_mdf_search_form.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/shortcode/do_mdf_search_form.php
+++ b/views/shortcode/do_mdf_search_form.php
@@ -48 +48 @@
+                // FIX: esc_html( $show_items_count_text )   /* or esc_attr / wp_kses_post depending on context */
                 echo wp_kses_post(wp_unslash(sprintf($show_items_count_text, (isset($_REQUEST['meta_data_filter_count']) ? (int)$_REQUEST['meta_data_filter_count'] : 0))));
```

### ⚫ XSS — `views/widgets/search.php:165` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/widgets/search.php
+++ b/views/widgets/search.php
@@ -165 +165 @@
+                // FIX: esc_html( $meta_data_filter_bool )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="hidden" name="meta_data_filter_bool" value="<?php echo esc_html($meta_data_filter_bool) ?>" />
```

### ⚫ XSS — `views/widgets/search.php:194` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/widgets/search.php
+++ b/views/widgets/search.php
@@ -194 +194 @@
+            // FIX: esc_html( $mdf_tax_bool )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="mdf_tax_bool" value="<?php echo esc_html($mdf_tax_bool) ?>" />
```

### ⚫ SQL_INJECTION — `ext/utilities.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis sqli: $posts reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### ⚫ SQL_INJECTION — `index.php:917` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis sqli: $posts reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `views/page/draw_back_page_items.php:114` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `views/page/draw_back_page_items.php:348` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=date_format_custom)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `views/page/draw_back_page_items.php:414` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `views/page/draw_back_page_items.php:498` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `views/shortcode/post_features_panel.php:66` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_from)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `views/shortcode/post_features_panel.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_to)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `index.php:475` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `views/widgets/search.php:143` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### ⚫ AUTH_BYPASS — `ext/mdf_posts_messenger/mdf_posts_messenger.php:294` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `secret compared with == not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis authbypass: secret compared with == not hash_equals (HIGH) from SLASHED-REQUEST in mdf_external_cron_init - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `ext/mdf_posts_messenger/mdf_posts_messenger.php:237` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis nonce: handler mdf_remove_subscr is [PUBLIC | HIGH] with guard=mdf_posts_messenger and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-meta-data-filter-and-taxonomy-filter
Version:         1.3.9
Finding:         broken_access_control via authed-ajax:mdf_posts_messenger_add_subscr
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 33
Root Cause:      wp_ajax_mdf_posts_messenger_add_subscr -> mdf_add_subscr()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
