# Vulnerability Scan Report — `e2pdf` v1.32.43

- Generated: 2026-09-01 06:19:54Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f908778a058e51b4a6c6a26387a577c299c7b5f4b33d0370cfd0bcdfe0b1dc45`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 23 |

> Knowledge base has 23 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ XXE — `classes/extension/e2pdf-woocommerce.php:2331` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XXE candidate via dataflow [multi-hop]: taint reaches DOMDocument_load

**Suggested fix (diff):**

```diff
--- a/classes/extension/e2pdf-woocommerce.php
+++ b/classes/extension/e2pdf-woocommerce.php
@@ -2331 +2331 @@
+// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 preg_match_all('/' . $this->helper->load('shortcode')->get_shortcode_regex($tagnames) . '/', $content, $shortcodes);
```

### ⚫ XXE — `classes/extension/e2pdf-woocommerce.php:2345` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XXE candidate via dataflow [multi-hop]: taint reaches DOMDocument_load

**Suggested fix (diff):**

```diff
--- a/classes/extension/e2pdf-woocommerce.php
+++ b/classes/extension/e2pdf-woocommerce.php
@@ -2345 +2345 @@
+// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 if ($this->helper->load('shortcode')->is_attachment($shortcode, $atts)) { // phpcs:ignore Generic.CodeAnalysis.EmptyStatement.DetectedIf
```

### ⚫ XXE — `classes/extension/e2pdf-woocommerce.php:2349` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XXE candidate via dataflow [multi-hop]: taint reaches DOMDocument_load

**Suggested fix (diff):**

```diff
--- a/classes/extension/e2pdf-woocommerce.php
+++ b/classes/extension/e2pdf-woocommerce.php
@@ -2349 +2349 @@
+// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 $template->load($atts['id']);
```

### ⚫ SQLI — `classes/extension/e2pdf-woocommerce.php:464` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/extension/e2pdf-woocommerce.php
+++ b/classes/extension/e2pdf-woocommerce.php
@@ -464 +464 @@
+                            // FIX: $wpdb->prepare( "... WHERE col = %s", $item_id )   /* never interpolate raw */
                             $item_id = $wpdb->get_var($wpdb->prepare('SELECT `items`.`order_item_id` FROM `' . $wpdb->prefix . 'woocommerce_order_items` `items` INNER JOIN `' . $wpdb->prefix . "woocommerce_order_itemmeta` `itemmeta` ON `itemmeta`.`order_item_id` = `items`.`order_item_id` AND (`itemmeta`.`meta_key` = '_product_id' OR `itemmeta`.`meta_key` = '_variation_id' ) AND `itemmeta`.`meta_value` = %d WHERE `items`.`order_id` = %d and `items`.`order_item_type` = 'line_item' and `items`.`order_item_id` NOT IN ( '" . implode("','", $item_ids) . "' ) ORDER BY `items`.`order_item_id` ASC", $download->get_product_id(), $download->get_order_id()));
```

### ⚫ SQLI — `classes/extension/e2pdf-woocommerce.php:1520` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/extension/e2pdf-woocommerce.php
+++ b/classes/extension/e2pdf-woocommerce.php
@@ -1520 +1520 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $item_id )   /* never interpolate raw */
                     $item_id = $wpdb->get_var($wpdb->prepare('SELECT `items`.`order_item_id` FROM `' . $wpdb->prefix . 'woocommerce_order_items` `items` INNER JOIN `' . $wpdb->prefix . "woocommerce_order_itemmeta` `itemmeta` ON `itemmeta`.`order_item_id` = `items`.`order_item_id` AND (`itemmeta`.`meta_key` = '_product_id' OR `itemmeta`.`meta_key` = '_variation_id' ) AND `itemmeta`.`meta_value` = %d WHERE `items`.`order_id` = %d and `items`.`order_item_type` = 'line_item' and `items`.`order_item_id` NOT IN ( '" . implode("','", $item_ids) . "' ) ORDER BY `items`.`order_item_id` ASC", $download['product_id'], $download['order_id']));
```

### ⚫ XSS — `classes/view/page-e2pdf-debug.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=e2pdf_processor)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `classes/view/page-e2pdf-debug.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=e2pdf_font_processor)

**Suggested fix (diff):**

```diff

```

### ⚫ FILE_UPLOAD — `classes/controller/e2pdf-templates.php:1396` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis upload: NO-EXT-CHECK in ajax_upload (reach=AJAX-AUTH) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### ⚫ FILE_UPLOAD — `classes/controller/e2pdf-templates.php:1642` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis upload: NO-EXT-CHECK in ajax_reupload (reach=AJAX-AUTH) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### ⚫ FILE_UPLOAD — `classes/helper/e2pdf-cache.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis upload: NO-EXT-CHECK in cache_pdf (reach=SHORTCODE) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### ⚫ FILE_UPLOAD — `classes/model/e2pdf-shortcode.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis upload: NO-EXT-CHECK in e2pdf_attachment (reach=SHORTCODE) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### ⚫ FILE_UPLOAD — `classes/model/e2pdf-shortcode.php:556` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis upload: NO-EXT-CHECK in e2pdf_save (reach=AJAX-AUTH,SHORTCODE) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### ⚫ FILE_UPLOAD — `classes/model/e2pdf-shortcode.php:1979` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis upload: NO-EXT-CHECK in e2pdf_adobesign (reach=SHORTCODE) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `classes/controller/e2pdf-integrations.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=e2pdf_adobesign_code, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `classes/helper/e2pdf-license.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=e2pdf_license, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `classes/helper/e2pdf-license.php:86` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=e2pdf_license, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `classes/helper/e2pdf-license.php:109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=e2pdf_license, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `classes/model/e2pdf-adobesign.php:119` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=e2pdf_adobesign_refresh_token, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `classes/model/e2pdf-adobesign.php:120` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=e2pdf_adobesign_api_access_point, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `classes/model/e2pdf-adobesign.php:121` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=e2pdf_adobesign_web_access_point, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `classes/model/e2pdf-adobesign.php:122` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=e2pdf_adobesign_access_token, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `classes/model/e2pdf-adobesign.php:123` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=e2pdf_adobesign_refresh_token, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `classes/model/e2pdf-gdrive.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=e2pdf_gdrive_access_token, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          e2pdf
Version:         1.32.43
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 23
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
