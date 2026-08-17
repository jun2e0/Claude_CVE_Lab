# Vulnerability Scan Report — `testimonial-slider` v1.3.3

- Generated: 2026-08-17 02:56:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `814ef55cc8bcb5b098595c0e95fe684023b2397e0cd8c2c3730ed28d7d09a0a4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 SQLI — `includes/testimonial-slider-functions.php:55` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $slider_id)]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/includes/testimonial-slider-functions.php
+++ b/includes/testimonial-slider-functions.php
@@ -55 +55 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->query($check);
```

### 🔵 XSS — `includes/testimonial-slider-functions.php:156` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/testimonial-slider-functions.php
+++ b/includes/testimonial-slider-functions.php
@@ -156 +156 @@
+	 // FIX: esc_html( $_POST['_slider_update_review_me_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
 	 if (empty($_POST['_slider_update_review_me_nonce']) || !wp_verify_nonce($_POST['_slider_update_review_me_nonce'], 'slider_update_review_me_nonce')) die('Security check.');
```

### ⚪ LFI — `settings/settings.php:170` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/settings/settings.php
+++ b/settings/settings.php
@@ -170 +170 @@
-				$imported_settings=file_get_contents($_FILES['settings_file']['tmp_name']); 
+				// FIX: use an allowlist; validate_file($imported_settings) and restrict to a known base dir
+				$imported_settings=file_get_contents($_FILES['settings_file']['tmp_name']);
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/testimonial-slider-functions.php:153` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:testimonial_update_review_me`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax testimonial_update_review_me() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/testimonial-slider-functions.php:46` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $result reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/testimonial-slider-functions.php:55` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $result reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/testimonial-slider-functions.php:63` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $result reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `settings/sliders.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/settings/sliders.php
+++ b/settings/sliders.php
@@ -19 +19 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query($wpdb->prepare("DELETE FROM $table_name WHERE post_id = %d AND slider_id = %d LIMIT 1"), $post_id, $current_slider);
```

### ⚫ XSS — `slider_versions/testimonial_1.php:274` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/slider_versions/testimonial_1.php
+++ b/slider_versions/testimonial_1.php
@@ -274 +274 @@
+					// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 					jQuery("#slider_tabs").tabs({fx: { opacity: "toggle", duration: 300}, active: <?php echo esc_js($active_tab);?> }).addClass( "ui-tabs-vertical-left ui-helper-clearfix" );jQuery( "#slider_tabs li" ).removeClass( "ui-corner-top" ).addClass( "ui-corner-left" );
```

---

```
======================================
Round Summary

Target:          testimonial-slider
Version:         1.3.3
Finding:         sqli via wpdb->query
Status:          likely_true_positive_dataflow
Candidates:      7  FalsePositives(x-verified): 2
Root Cause:      $result = $wpdb->query($check);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
