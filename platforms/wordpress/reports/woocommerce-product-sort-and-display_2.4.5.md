# Vulnerability Scan Report — `woocommerce-product-sort-and-display` v2.4.5

- Generated: 2026-08-11 05:35:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7ccf234b1e9601d66ca29afc222816010da057adc1fd31a14f7a3596daddeb90`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 38 |
| 🟢 likely_true_positive_dataflow | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `classes/class-wc-psad.php:573` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/class-wc-psad.php
+++ b/classes/class-wc-psad.php
@@ -573 +573 @@
+// FIX: esc_html( $enable_product_showing_count )   /* or esc_attr / wp_kses_post depending on context */
 if ( $enable_product_showing_count == 'yes' ) echo '<span class="product_categories_showing_count">'.__('Showing', 'woocommerce-product-sort-and-display' ). ' 1 - ' .$count_posts_get.' '.__('of', 'woocommerce-product-sort-and-display' ). ' '. $total_posts .' '. __('products in this Category', 'woocommerce-product-sort-and-display' ).'</span> ';
```

### 🟠 XSS — `classes/class-wc-psad.php:595` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/class-wc-psad.php
+++ b/classes/class-wc-psad.php
@@ -595 +595 @@
+// FIX: esc_html( $list_products['products_output'] )   /* or esc_attr / wp_kses_post depending on context */
 echo $list_products['products_output'];
```

### 🟢 XSS — `classes/class-wc-psad.php:569` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/class-wc-psad.php
+++ b/classes/class-wc-psad.php
@@ -569 +569 @@
+// FIX: esc_html( $category )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div id="products_categories_row_'.$category->term_id.'" class="products_categories_row">';
```

### 🟢 XSS — `classes/class-wc-psad.php:577` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/class-wc-psad.php
+++ b/classes/class-wc-psad.php
@@ -577 +577 @@
+// FIX: esc_html( $category )   /* or esc_attr / wp_kses_post depending on context */
 if( trim($category->description) != '' ) echo '<blockquote class="term-description"><p>'.$category->description.'</p></blockquote>';
```

### 🟢 XSS — `classes/class-wc-psad.php:600` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/class-wc-psad.php
+++ b/classes/class-wc-psad.php
@@ -600 +600 @@
+// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="click_more_each_categories" style="width:100%;clear:both;"><a class="categories_click '.$class.'" id="'.$category->term_id.'" href="'.$term_link_sub_html.'">'.$psad_es_category_item_bt_text.'</a></div>';
```

### 🔶 XSS — `templates/customized_style.php:121` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_shop_bt_align)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:123` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_shop_link_align)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:128` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_shop_bt_bg)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:129` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_shop_bt_bg_from)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:130` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_shop_bt_bg_from)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:131` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_shop_bt_bg_from)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:132` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_shop_bt_bg_from)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:135` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_shop_bt_border)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:138` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_shop_bt_shadow)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:141` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_shop_bt_font)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:143` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_shop_bt_padding_tb)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:144` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_shop_bt_margin_top)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:145` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_shop_bt_margin_bottom)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:147` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_shop_bt_align)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:152` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_shop_link_font)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:154` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_shop_link_align)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:155` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_shop_link_margin_top)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:156` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_shop_link_margin_bottom)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:159` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_shop_link_font_hover_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:176` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_category_item_bt_align)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:178` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_category_item_link_align)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:183` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_category_item_bt_bg)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:184` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_category_item_bt_bg_from)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:185` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_category_item_bt_bg_from)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:186` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_category_item_bt_bg_from)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:187` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_category_item_bt_bg_from)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:190` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_category_item_bt_border)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:193` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_view_all_bt_shadow)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:196` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_category_item_bt_font)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:198` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_view_all_bt_padding_tb)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:200` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_category_item_bt_align)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:205` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_category_item_link_font)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:207` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_category_item_link_align)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:210` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_es_category_item_link_font_hover_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:223` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_seperator_border)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:224` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_seperator_padding_top)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/customized_style.php:228` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=psad_seperator_border)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `classes/class-wc-psad-functions.php:199` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler flush_cached_cat_list is [NO-GUARD | HIGH] with guard=wp_ajax_woocommerce_term_ordering and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woocommerce-product-sort-and-display
Version:         2.4.5
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      43  FalsePositives(x-verified): 0
Root Cause:      if ( $enable_product_showing_count == 'yes' ) echo '<span class="product_categor
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
