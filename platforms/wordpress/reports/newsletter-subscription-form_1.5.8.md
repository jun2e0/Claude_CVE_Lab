# Vulnerability Scan Report — `newsletter-subscription-form` v1.5.8

- Generated: 2026-07-25 02:24:54Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `a426219bda79310ceabaa04a055f9e25eea4f9416b6f69f7736d61ba12b9bc68`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 SQLI — `newsletter-subscription-form.php:99` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->get_row with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/newsletter-subscription-form.php
+++ b/newsletter-subscription-form.php
@@ -99 +99 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $user_search_result )   /* never interpolate raw */
         $user_search_result = $wpdb->get_row("SELECT * FROM `$table_name` WHERE `email` LIKE '$email' AND `act_code` LIKE '$act_code'");
```

### 🟠 SQLI — `newsletter-subscription-form.php:107` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/newsletter-subscription-form.php
+++ b/newsletter-subscription-form.php
@@ -107 +107 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 if ($wpdb->query("UPDATE `$table_name` SET `flag` = '1' WHERE `email` = '$email'")) {
```

### ⚪ SQLI — `options/themes/select_template1.php:256` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/options/themes/select_template1.php
+++ b/options/themes/select_template1.php
@@ -256 +256 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $user_search_result )   /* never interpolate raw */
             $user_search_result = $wpdb->get_row("SELECT * FROM `$table_name` WHERE `email` LIKE '$email' AND `act_code` LIKE '$act_code'");
```

### ⚪ SQLI — `options/themes/select_template1.php:263` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/options/themes/select_template1.php
+++ b/options/themes/select_template1.php
@@ -263 +263 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                     if ($wpdb->query("UPDATE `$table_name` SET `flag` = '1' WHERE `email` = '$email'")) {
```

## Cross-verified false positives

### ⚫ XSS — `options/option-data.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options/option-data.php
+++ b/options/option-data.php
@@ -22 +22 @@
+				// FIX: esc_html( $wl_nls_options['select_template'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo esc_html($wl_nls_options['select_template'] = sanitize_text_field($_POST['select_template']));
```

---

```
======================================
Round Summary

Target:          newsletter-subscription-form
Version:         1.5.8
Finding:         sqli via wpdb->get_row
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      $user_search_result = $wpdb->get_row("SELECT * FROM `$table_name` WHERE `email` 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
