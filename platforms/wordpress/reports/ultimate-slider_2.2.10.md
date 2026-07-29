# Vulnerability Scan Report — `ultimate-slider` v2.2.10

- Generated: 2026-07-29 23:19:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `60647d2bc88a7652833480af43f6a2e555ec48cdb2915a44b0b45d2a9308f0ae`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 7 |
| 🟣 authz_review | 5 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/CustomPostTypes.class.php:229` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/CustomPostTypes.class.php
+++ b/includes/CustomPostTypes.class.php
@@ -229 +229 @@
+// FIX: esc_html( $content_type )   /* or esc_attr / wp_kses_post depending on context */
 <input type='radio' name='content_type' value='current_post' <?php echo ( ( $content_type == 'current_post' or $content_type == '' ) ? 'checked' : '' ); ?> />
```

### 🟢 XSS — `includes/CustomPostTypes.class.php:237` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/CustomPostTypes.class.php
+++ b/includes/CustomPostTypes.class.php
@@ -237 +237 @@
+// FIX: esc_html( $content_type )   /* or esc_attr / wp_kses_post depending on context */
 <input type='radio' name='content_type' value='upcp_product' <?php echo ( $content_type == 'upcp_product' ? 'checked' : '' ); ?> <?php echo ( empty( $upcp_products ) ? 'disabled' : '' ); ?> />
```

### 🟢 XSS — `includes/CustomPostTypes.class.php:247` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/CustomPostTypes.class.php
+++ b/includes/CustomPostTypes.class.php
@@ -247 +247 @@
+// FIX: esc_html( $product )   /* or esc_attr / wp_kses_post depending on context */
 <option value='<?php echo $product->ID; ?>' <?php echo ( ( $content_type == "upcp_product" and $product->ID == $upcp_product_id ) ? 'selected' : '' ); ?> >
```

### 🟢 XSS — `includes/CustomPostTypes.class.php:256` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/CustomPostTypes.class.php
+++ b/includes/CustomPostTypes.class.php
@@ -256 +256 @@
+// FIX: esc_html( $content_type )   /* or esc_attr / wp_kses_post depending on context */
 <input type='radio' name='content_type' value='woocommerce_product' <?php echo ( $content_type == 'woocommerce_product' ? 'checked' : '' ); ?> <?php echo ( empty( $wc_products ) ? 'disabled' : '' ); ?> />
```

### 🟢 XSS — `includes/CustomPostTypes.class.php:266` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/CustomPostTypes.class.php
+++ b/includes/CustomPostTypes.class.php
@@ -266 +266 @@
+// FIX: esc_html( $product )   /* or esc_attr / wp_kses_post depending on context */
 <option value='<?php echo $product->ID; ?>' <?php echo ( ( $content_type == "woocommerce_product" and $product->ID == $wc_product_id ) ? 'selected' : '' ); ?> >
```

### 🟢 XSS — `includes/CustomPostTypes.class.php:338` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/CustomPostTypes.class.php
+++ b/includes/CustomPostTypes.class.php
@@ -338 +338 @@
+// FIX: esc_html( $image_type )   /* or esc_attr / wp_kses_post depending on context */
 <input type='radio' class='ewd-us-image-radio' name='use_image' value='featured' <?php echo ( ( $image_type == 'featured' or $image_type == '' ) ? 'checked' : '' ); ?> />
```

### 🟢 XSS — `includes/CustomPostTypes.class.php:347` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/CustomPostTypes.class.php
+++ b/includes/CustomPostTypes.class.php
@@ -347 +347 @@
+// FIX: esc_html( $image_type )   /* or esc_attr / wp_kses_post depending on context */
 <input type='radio' class='ewd-us-image-radio' name='use_image' value='youtube_video' <?php echo ( $image_type == 'youtube_video' ? 'checked' : '' ); ?> />
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/CustomPostTypes.class.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ewd_us_slides_update_order`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_slides_order() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/InstallationWalkthrough.class.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:us_welcome_add_slide`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax create_slide() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/InstallationWalkthrough.class.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:us_welcome_add_slider_page`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax add_slider_page() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/InstallationWalkthrough.class.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:us_welcome_set_options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax set_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ReviewAsk.class.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ewd_us_hide_review_ask`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax hide_review_ask() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ultimate-slider
Version:         2.2.10
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      12  FalsePositives(x-verified): 0
Root Cause:      <input type='radio' name='content_type' value='current_post' <?php echo ( ( $con
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
