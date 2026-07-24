# Vulnerability Scan Report — `ba-book-everything` v1.8.26

- Generated: 2026-07-24 03:20:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ccfc78977ff6e71b4469dc9546a9360f08650605818827205a9c2d05ff48f3ac`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/class-babe-captcha.php:172` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-babe-captcha.php
+++ b/includes/class-babe-captcha.php
@@ -172 +172 @@
+		// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 		error_log( 'babe_recaptcha_validate fired. POST: ' . print_r( $_POST, true ) . ' GET: ' . print_r( $_GET, true ) );
```

### ⚪ XSS — `includes/class-babe-order-admin.php:304` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-babe-order-admin.php
+++ b/includes/class-babe-order-admin.php
@@ -304 +304 @@
+            // FIX: esc_html( $date_from )   /* or esc_attr / wp_kses_post depending on context */
             echo $date_from;
```

### ⚪ XSS — `includes/widgets/class-babe-search-filter-terms.php:54` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/widgets/class-babe-search-filter-terms.php
+++ b/includes/widgets/class-babe-search-filter-terms.php
@@ -54 +54 @@
+     // FIX: esc_html( $args )   /* or esc_attr / wp_kses_post depending on context */
      echo '<div class="widget-babe-search-filter-terms">'.BABE_Post_types::get_terms_children_hierarchy($args, $selected_arr).'</div>';
```

## Cross-verified false positives

### ⚫ SQLI — `includes/class-babe-prices.php:949` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-babe-prices.php
+++ b/includes/class-babe-prices.php
@@ -949 +949 @@
+             // FIX: $wpdb->prepare( "... WHERE col = %s", $rates )   /* never interpolate raw */
              $rates = $wpdb->get_results("SELECT rate_id, rate_order FROM ".self::$table_rate." WHERE booking_obj_id = ".absint($_POST['post_id'])." ORDER BY rate_order ASC", ARRAY_A);
```

---

```
======================================
Round Summary

Target:          ba-book-everything
Version:         1.8.26
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      error_log( 'babe_recaptcha_validate fired. POST: ' . print_r( $_POST, true ) . '
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
