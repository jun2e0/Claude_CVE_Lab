# Vulnerability Scan Report — `agile-store-locator` v1.6.11

- Generated: 2026-07-22 10:16:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b4a1c90005bbaeda5ada65d6c7ff0cf7dae93e0447bfe33aca4b8617e6c815e1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |
| 🟡 likely_true_positive_semgrep | 13 |
| 🟢 likely_true_positive_dataflow | 3 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/partials/manage_store.php:81` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/partials/manage_store.php
+++ b/admin/partials/manage_store.php
@@ -81 +81 @@
+                                    // FIX: esc_html( $_GET['categories'] )   /* or esc_attr / wp_kses_post depending on context */
                                     echo ' (' . \AgileStoreLocator\Helper::get_category_name($_GET['categories']) . ')';
```

### 🟠 LFI — `includes/admin/logo.php:48` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/admin/logo.php
+++ b/includes/admin/logo.php
@@ -48 +48 @@
+            // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
             $content   = file_get_contents($img_path);
```

### 🟠 LFI — `includes/admin/logo.php:166` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/admin/logo.php
+++ b/includes/admin/logo.php
@@ -166 +166 @@
+                // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
                 $content  = file_get_contents($img_path);
```

### 🟠 SQLI — `includes/admin/setting.php:87` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/admin/setting.php
+++ b/includes/admin/setting.php
@@ -87 +87 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $c )   /* never interpolate raw */
             $c = $wpdb->get_results("SELECT count(*) AS 'count' FROM {$prefix}settings WHERE `type` = '{$type}'");
```

### 🟠 SQLI — `includes/admin/store-lite.php:737` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/includes/admin/store-lite.php
+++ b/includes/admin/store-lite.php
@@ -737 +737 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 if($wpdb->query($update_sql)) {
```

### 🟠 SQLI — `includes/admin/store.php:992` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/includes/admin/store.php
+++ b/includes/admin/store.php
@@ -992 +992 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 if ($wpdb->query($update_sql)) {
```

### 🟡 SQLI — `includes/admin/category.php:114` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/category.php
+++ b/includes/admin/category.php
@@ -114 +114 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $cResults )   /* never interpolate raw */
 $cResults      = $wpdb->get_results("SELECT * FROM ".ASL_PREFIX."categories WHERE id IN (".$item_ids.")");
```

### 🟡 SQLI — `includes/admin/category.php:126` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/category.php
+++ b/includes/admin/category.php
@@ -126 +126 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 if($wpdb->query($delete_sql))
```

### 🟡 SQLI — `includes/admin/lead.php:49` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/lead.php
+++ b/includes/admin/lead.php
@@ -49 +49 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $mResults )   /* never interpolate raw */
 $mResults      = $wpdb->get_results('SELECT * FROM ' . ASL_PREFIX . 'leads WHERE id IN (' . $item_ids . ')');
```

### 🟡 SQLI — `includes/admin/lead.php:57` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/lead.php
+++ b/includes/admin/lead.php
@@ -57 +57 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 if ($wpdb->query($delete_sql)) {
```

### 🟡 SQLI — `includes/admin/logo.php:106` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/logo.php
+++ b/includes/admin/logo.php
@@ -106 +106 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $mResults )   /* never interpolate raw */
 $mResults      = $wpdb->get_results('SELECT * FROM ' . ASL_PREFIX . 'storelogos WHERE id IN (' . $item_ids . ')');
```

### 🟡 SQLI — `includes/admin/logo.php:114` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/logo.php
+++ b/includes/admin/logo.php
@@ -114 +114 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 if ($wpdb->query($delete_sql)) {
```

### 🟡 SQLI — `includes/admin/marker.php:51` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/marker.php
+++ b/includes/admin/marker.php
@@ -51 +51 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $mResults )   /* never interpolate raw */
 $mResults      = $wpdb->get_results('SELECT * FROM ' . ASL_PREFIX . 'markers WHERE id IN (' . $item_ids . ')');
```

### 🟡 SQLI — `includes/admin/marker.php:59` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/marker.php
+++ b/includes/admin/marker.php
@@ -59 +59 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 if ($wpdb->query($delete_sql)) {
```

### 🟡 LFI — `includes/admin/setting.php:382` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/setting.php
+++ b/includes/admin/setting.php
@@ -382 +382 @@
+// FIX: use an allowlist; validate_file($html) and restrict to a known base dir
 $html = file_get_contents($view_file_path);
```

### 🟡 LFI — `includes/admin/setting.php:519` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/setting.php
+++ b/includes/admin/setting.php
@@ -519 +519 @@
+// FIX: use an allowlist; validate_file($html) and restrict to a known base dir
 $html = file_get_contents($view_file_path);
```

### 🟡 SQLI — `includes/admin/store-lite.php:704` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/store-lite.php
+++ b/includes/admin/store-lite.php
@@ -704 +704 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 if($wpdb->query($delete_sql)) {
```

### 🟡 SQLI — `includes/admin/store.php:960` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/store.php
+++ b/includes/admin/store.php
@@ -960 +960 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 if ($wpdb->query($delete_sql)) {
```

### 🟡 SQLI — `includes/frontend/request.php:230` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/request.php
+++ b/includes/frontend/request.php
@@ -230 +230 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $all_results )   /* never interpolate raw */
 $all_results = $wpdb->get_results($query);
```

### 🟢 PATH_TRAVERSAL — `includes/admin/logo.php:50` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/admin/logo.php
+++ b/includes/admin/logo.php
@@ -50 +50 @@
+// FIX: sanitize_file_name( basename( $put ) ) + base-dir containment check
 $put       = file_put_contents(ASL_UPLOAD_DIR . 'Logo/' . $pathinfo['filename'] . '.' . $pathinfo['extension'], $content);
```

### 🟢 PATH_TRAVERSAL — `includes/admin/logo.php:168` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/admin/logo.php
+++ b/includes/admin/logo.php
@@ -168 +168 @@
+// FIX: sanitize_file_name( basename( $put ) ) + base-dir containment check
 $put      = file_put_contents(ASL_UPLOAD_DIR . 'Logo/' . $pathinfo['filename'] . '.' . $pathinfo['extension'], $content);
```

### 🟢 DESERIALIZE — `includes/admin/setting.php:617` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/admin/setting.php
+++ b/includes/admin/setting.php
@@ -617 +617 @@
+// FIX: json_decode($cards_shortcode_presets) OR unserialize($cards_shortcode_presets, ['allowed_classes' => false])
 $cards_shortcode_presets = $cards_shortcode_presets ? maybe_unserialize($cards_shortcode_presets) : [];
```

### ⚪ SQLI — `includes/admin/store.php:485` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/store.php
+++ b/includes/admin/store.php
@@ -485 +485 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
         $result = $wpdb->get_results('SELECT * FROM ' . ASL_PREFIX . 'stores WHERE id = ' . $store_id);
```

### ⚪ SQLI — `includes/admin/store.php:505` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/store.php
+++ b/includes/admin/store.php
@@ -505 +505 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $s_categories )   /* never interpolate raw */
                 $s_categories = $wpdb->get_results('SELECT * FROM ' . ASL_PREFIX . 'stores_categories WHERE store_id = ' . $store_id);
```

## Cross-verified false positives

### ⚫ XSS — `includes/frontend/request.php:350` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/request.php
+++ b/includes/frontend/request.php
@@ -350 +350 @@
+// FIX: esc_html( $all_results )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($all_results);die;
```

### ⚫ PATH_TRAVERSAL — `includes/admin/setting.php:482` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/admin/setting.php
+++ b/includes/admin/setting.php
@@ -482 +482 @@
+// FIX: sanitize_file_name( basename( $real_file_path ) ) + base-dir containment check
 file_put_contents($real_file_path, $html);
```

### ⚫ SQLI — `includes/admin/category.php:193` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/category.php
+++ b/includes/admin/category.php
@@ -193 +193 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $old_icon )   /* never interpolate raw */
         $old_icon     = $wpdb->get_results($wpdb->prepare("SELECT * FROM ".ASL_PREFIX."categories WHERE id = %d", $data['category_id']));
```

### ⚫ SQLI — `includes/admin/label.php:54` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/label.php
+++ b/includes/admin/label.php
@@ -54 +54 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $get_row )   /* never interpolate raw */
         $get_row = $wpdb->get_row( $wpdb->prepare("SELECT * FROM ".ASL_PREFIX."configs WHERE `type` = %s  AND `key` = %s", 'label' , $key ));
```

### ⚫ SQLI — `includes/admin/logo.php:181` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/logo.php
+++ b/includes/admin/logo.php
@@ -181 +181 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $old_icon )   /* never interpolate raw */
                 $old_icon     = $wpdb->get_results($wpdb->prepare('SELECT * FROM ' . ASL_PREFIX . 'storelogos WHERE id = %d', $data['logo_id']));
```

### ⚫ SQLI — `includes/admin/store.php:885` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/store.php
+++ b/includes/admin/store.php
@@ -885 +885 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query('DELETE FROM ' . ASL_PREFIX . 'stores_categories WHERE store_id = ' . intval($store_id));
```

### ⚫ SQLI — `includes/admin/store.php:1042` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/store.php
+++ b/includes/admin/store.php
@@ -1042 +1042 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $store )   /* never interpolate raw */
         $store   = $wpdb->get_results($wpdb->prepare('SELECT * FROM ' . ASL_PREFIX . 'stores WHERE id = %d', $store_id));
```

### ⚫ SQLI — `includes/frontend/app.php:485` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/app.php
+++ b/includes/frontend/app.php
@@ -485 +485 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
             $results  = $wpdb->get_results($wpdb->prepare($query, [$q_param]));
```

---

```
======================================
Round Summary

Target:          agile-store-locator
Version:         1.6.11
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      24  FalsePositives(x-verified): 8
Root Cause:      echo ' (' . \AgileStoreLocator\Helper::get_category_name($_GET['categories']) . 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
