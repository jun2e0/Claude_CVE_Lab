# Vulnerability Scan Report — `datafeedr-product-sets` v1.3.24

- Generated: 2026-07-23 12:16:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e4cfa2521d235245ceee6f3ba057339109893ab9a5ab1747afc7cd3e24bbdd5a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 17 |
| 🔵 inconclusive_authgated | 4 |
| 🟣 authz_review | 10 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `classes/class-dfrps-cpt.php:382` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/class-dfrps-cpt.php
+++ b/classes/class-dfrps-cpt.php
@@ -382 +382 @@
+// FIX: esc_html( $settings['enabled'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input name="enabled" type="checkbox" ' . checked( 'on', $settings['enabled'], false ) . ' id="enabled">' . __( 'Enabled', 'datafeedr-product-sets' );
```

### 🟢 XSS — `classes/class-dfrps-cpt.php:386` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/class-dfrps-cpt.php
+++ b/classes/class-dfrps-cpt.php
@@ -386 +386 @@
+// FIX: esc_html( $show )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="options" ' . $show . '>';
```

### 🟢 XSS — `classes/class-dfrps-cpt.php:390` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/class-dfrps-cpt.php
+++ b/classes/class-dfrps-cpt.php
@@ -390 +390 @@
+// FIX: esc_html( $settings['interval'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="radio" class="interval" name="interval" value="day_of_week" id="day-of-week" ' . checked( 'day_of_week', $settings['interval'], false ) . ' >';
```

### 🟢 XSS — `classes/class-dfrps-cpt.php:396` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/class-dfrps-cpt.php
+++ b/classes/class-dfrps-cpt.php
@@ -396 +396 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->day_of_week( $settings );
```

### 🟢 XSS — `classes/class-dfrps-cpt.php:407` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/class-dfrps-cpt.php
+++ b/classes/class-dfrps-cpt.php
@@ -407 +407 @@
+// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="' . $value . '" ' . selected( $value, $hour, false ) . '>' . $value . '</option>';
```

### 🟢 XSS — `classes/class-dfrps-cpt.php:414` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/class-dfrps-cpt.php
+++ b/classes/class-dfrps-cpt.php
@@ -414 +414 @@
+// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="' . $value . '" ' . selected( $value, $minute, false ) . '>' . $value . '</option>';
```

### 🟢 XSS — `classes/class-dfrps-cpt.php:1477` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/class-dfrps-cpt.php
+++ b/classes/class-dfrps-cpt.php
@@ -1477 +1477 @@
+// FIX: esc_html( $add_update_button_text )   /* or esc_attr / wp_kses_post depending on context */
 <input type="submit" class="button button-primary" id="dfrps_cpt_save_search" value="<?php echo $add_update_button_text; ?>" />
```

### 🟢 XSS — `functions/ajax.php:394` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions/ajax.php
+++ b/functions/ajax.php
@@ -394 +394 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html;
```

### 🟢 XSS — `functions/ajax.php:416` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions/ajax.php
+++ b/functions/ajax.php
@@ -416 +416 @@
+// FIX: esc_html( $percent )   /* or esc_attr / wp_kses_post depending on context */
 echo dfrps_progress_bar( $percent );
```

### 🟢 XSS — `functions/ajax.php:672` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions/ajax.php
+++ b/functions/ajax.php
@@ -672 +672 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 echo dfrapi_output_api_error( $data );
```

### 🟢 XSS — `functions/ajax.php:712` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions/ajax.php
+++ b/functions/ajax.php
@@ -712 +712 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 echo dfrapi_output_api_error( $data );
```

### 🟢 XSS — `functions/ajax.php:743` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions/ajax.php
+++ b/functions/ajax.php
@@ -743 +743 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 echo dfrapi_output_api_error( $data );
```

### 🟢 XSS — `functions/ajax.php:771` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions/ajax.php
+++ b/functions/ajax.php
@@ -771 +771 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 echo dfrapi_output_api_error( $data );
```

### 🟢 XSS — `functions/helper.php:312` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $context/$data)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions/helper.php
+++ b/functions/helper.php
@@ -312 +312 @@
+// FIX: esc_html( $data['params'] )   /* or esc_attr / wp_kses_post depending on context */
 <div class="dfrps_query"><span><?php echo dfrapi_display_api_request( $data['params'] ); ?></span></div>
```

### 🟢 XSS — `functions/helper.php:316` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $context/$data)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions/helper.php
+++ b/functions/helper.php
@@ -316 +316 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 echo dfrps_display_query_complexity_score( $data, $context );
```

### 🟢 XSS — `functions/helper.php:326` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $context/$data)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions/helper.php
+++ b/functions/helper.php
@@ -326 +326 @@
+// FIX: esc_html( $pagination )   /* or esc_attr / wp_kses_post depending on context */
 echo $pagination;
```

### 🟢 DESERIALIZE — `functions/helper.php:452` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $set_id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/functions/helper.php
+++ b/functions/helper.php
@@ -452 +452 @@
+// FIX: json_decode($last_update) OR unserialize($last_update, ['allowed_classes' => false])
 $last_update  = maybe_unserialize( $meta['_dfrps_cpt_previous_update_info'][0] );
```

### 🔵 XSS — `functions/ajax.php:682` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/functions/ajax.php
+++ b/functions/ajax.php
@@ -682 +682 @@
+		// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 		echo dfrps_format_product_list( $data, $context );
```

### 🔵 XSS — `functions/ajax.php:725` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/functions/ajax.php
+++ b/functions/ajax.php
@@ -725 +725 @@
+		// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 		echo dfrps_format_product_list( $data, $context );
```

### 🔵 XSS — `functions/ajax.php:753` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/functions/ajax.php
+++ b/functions/ajax.php
@@ -753 +753 @@
+		// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 		echo dfrps_format_product_list( $data, $context );
```

### 🔵 XSS — `functions/ajax.php:781` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/functions/ajax.php
+++ b/functions/ajax.php
@@ -781 +781 @@
+		// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 		echo dfrps_format_product_list( $data, $context );
```

### ⚪ XSS — `classes/class-dfrps-tabs.php:53` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/class-dfrps-tabs.php
+++ b/classes/class-dfrps-tabs.php
@@ -53 +53 @@
+		// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div class="wrap" id="' . self::$key . '_' . self::$current_tab . '">';
```

### 🟣 BROKEN_ACCESS_CONTROL — `functions/ajax.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dfrps_ajax_get_products`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dfrps_ajax_get_products() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `functions/ajax.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dfrps_ajax_save_query`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dfrps_ajax_save_query() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `functions/ajax.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dfrps_ajax_update_taxonomy`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dfrps_ajax_update_taxonomy() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `functions/ajax.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dfrps_ajax_update_import_into`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dfrps_ajax_update_import_into() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `functions/ajax.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dfrps_ajax_update_now`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dfrps_ajax_update_now() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `functions/ajax.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dfrps_ajax_delete_saved_search`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dfrps_ajax_delete_saved_search() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `functions/ajax.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dfrps_ajax_fix_missing_images`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dfrps_ajax_fix_missing_images() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `functions/ajax.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dfrps_ajax_batch_import_images`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dfrps_ajax_batch_import_images() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `functions/ajax.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dfrps_ajax_start_batch_image_import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dfrps_ajax_start_batch_image_import() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `functions/ajax.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dfrps_ajax_stop_batch_image_import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dfrps_ajax_stop_batch_image_import() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          datafeedr-product-sets
Version:         1.3.24
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      32  FalsePositives(x-verified): 0
Root Cause:      echo '<input name="enabled" type="checkbox" ' . checked( 'on', $settings['enable
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
