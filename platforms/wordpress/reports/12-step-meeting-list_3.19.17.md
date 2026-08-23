# Vulnerability Scan Report — `12-step-meeting-list` v3.19.17

- Generated: 2026-08-23 04:47:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1ab40a08cae840e4e07a03bc492b801df24af16dbacbc2325846cdf5636bd87b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 7 |
| 🟣 authz_review | 6 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 5 |
| 🟣 authz_review | 6 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/admin_lists.php:35` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/admin_lists.php
+++ b/includes/admin_lists.php
@@ -35 +35 @@
+        // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
         echo '<option value="' . esc_attr($key) . '"' . selected(isset($_GET['type']) && $_GET['type'] == $key) . '>' . esc_html($value) . '</option>';
```

### 🟠 XSS — `includes/admin_lists.php:49` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/admin_lists.php
+++ b/includes/admin_lists.php
@@ -49 +49 @@
+        // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
         echo '<option value="' . esc_attr($key) . '"' . selected(isset($_GET['data_source']) && $_GET['data_source'] == $key) . '>' . esc_html($value) . '</option>';
```

### 🟢 OPTIONS_WRITE — `includes/functions.php:828` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $address)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -828 +828 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('tsml_addresses', $addresses);
```

### 🟢 OPEN_REDIRECT — `includes/functions.php:1754` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1754 +1754 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $replacements, home_url() ) )
 wp_redirect(tsml_meetings_url($replacements));
```

### 🔵 LFI — `includes/admin_import.php:50` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin_import.php
+++ b/includes/admin_import.php
@@ -50 +50 @@
+            // FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
             } elseif (!$handle = fopen($_FILES['tsml_import']['tmp_name'], 'r')) {
```

### 🔵 OPTIONS_WRITE — `includes/admin_import.php:205` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin_import.php
+++ b/includes/admin_import.php
@@ -205 +205 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('tsml_auto_import', $tsml_auto_import);
```

### 🔵 OPTIONS_WRITE — `includes/admin_settings.php:28` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin_settings.php
+++ b/includes/admin_settings.php
@@ -28 +28 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('tsml_distance_units', $tsml_distance_units);
```

### 🔵 OPTIONS_WRITE — `includes/admin_settings.php:35` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin_settings.php
+++ b/includes/admin_settings.php
@@ -35 +35 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('tsml_contact_display', $tsml_contact_display);
```

### 🔵 OPTIONS_WRITE — `includes/admin_settings.php:43` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin_settings.php
+++ b/includes/admin_settings.php
@@ -43 +43 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('tsml_sharing', $tsml_sharing);
```

### ⚪ SQLI — `includes/functions.php:1253` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1253 +1253 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $types )   /* never interpolate raw */
     $types = $wpdb->get_col('SELECT
```

### ⚪ XSS — `templates/archive-meetings.php:317` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/archive-meetings.php
+++ b/templates/archive-meetings.php
@@ -317 +317 @@
+        // FIX: esc_html( $district )   /* or esc_attr / wp_kses_post depending on context */
         tax-mode="<?php echo $district ? 'district' : 'region' ?>"
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ajax.php:63` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tsml_typeahead`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler tsml_ajax_typeahead() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ajax.php:216` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tsml_feedback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler tsml_ajax_feedback() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ajax.php:295` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tsml_geocode`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler tsml_ajax_geocode() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ajax.php:353` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:meetings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler tsml_ajax_meetings() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ajax.php:382` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:meeting_guide`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler tsml_ajax_meeting_guide() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ajax.php:381` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:meeting_guide`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax tsml_ajax_meeting_guide() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/functions.php:661` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $term_ids reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/functions.php:662` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $term_ids reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/functions.php:663` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $term_ids reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/functions.php:677` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $post_ids reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/functions.php:678` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $post_ids reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/functions.php:679` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $post_ids reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/archive-meetings.php:317` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/admin_import.php:222` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin_import.php
+++ b/includes/admin_import.php
@@ -222 +222 @@
+                            // FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
                             <?php echo wp_kses($error, TSML_ALLOWED_HTML) ?>
```

### ⚫ XSS — `includes/admin_settings.php:263` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin_settings.php
+++ b/includes/admin_settings.php
@@ -263 +263 @@
+                                    // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
                                     <option value="<?php echo esc_attr($key) ?>" <?php selected($tsml_distance_units, $key) ?>>
```

### ⚫ XSS — `includes/admin_settings.php:280` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin_settings.php
+++ b/includes/admin_settings.php
@@ -280 +280 @@
+                                    // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
                                     <option value="<?php echo esc_attr($key) ?>" <?php selected($tsml_contact_display, $key) ?>>
```

### ⚫ XSS — `includes/admin_settings.php:366` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin_settings.php
+++ b/includes/admin_settings.php
@@ -366 +366 @@
+                                    // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
                                     <option value="<?php echo esc_attr($key) ?>" <?php selected($tsml_sharing, $key) ?>>
```

### ⚫ SQLI — `includes/save.php:305` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/save.php
+++ b/includes/save.php
@@ -305 +305 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $groups )   /* never interpolate raw */
         if ($groups = $wpdb->get_results($wpdb->prepare('SELECT ID, post_title, post_content FROM ' . $wpdb->posts . ' WHERE post_type = "tsml_group" AND post_title = "%s" ORDER BY id', stripslashes($_POST['group'])))) {
```

### ⚫ XSS — `templates/archive-meetings.php:316` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/archive-meetings.php
+++ b/templates/archive-meetings.php
@@ -316 +316 @@
+    // FIX: esc_html( $view )   /* or esc_attr / wp_kses_post depending on context */
     <div id="meetings" data-view="<?php echo esc_attr($view) ?>" data-mode="<?php echo esc_attr($mode) ?>"
```

### ⚫ XSS — `templates/archive-meetings.php:341` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/archive-meetings.php
+++ b/templates/archive-meetings.php
@@ -341 +341 @@
+                            // FIX: esc_html( $mode_label )   /* or esc_attr / wp_kses_post depending on context */
                             placeholder="<?php echo esc_attr($mode_label) ?>" aria-label="Search" <?php echo ($mode == 'me') ? 'disabled' : '' ?>>
```

### ⚫ XSS — `templates/archive-meetings.php:344` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/archive-meetings.php
+++ b/templates/archive-meetings.php
@@ -344 +344 @@
+                                // FIX: esc_html( $modes[$mode] )   /* or esc_attr / wp_kses_post depending on context */
                                 <i class="<?php echo esc_attr($modes[$mode]['icon']) ?>"></i>
```

### ⚫ XSS — `templates/archive-meetings.php:556` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/archive-meetings.php
+++ b/templates/archive-meetings.php
@@ -556 +556 @@
+                    // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                     <?php echo esc_html($message) ?>
```

---

```
======================================
Round Summary

Target:          12-step-meeting-list
Version:         3.19.17
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      24  FalsePositives(x-verified): 9
Root Cause:      echo '<option value="' . esc_attr($key) . '"' . selected(isset($_GET['type']) &&
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
