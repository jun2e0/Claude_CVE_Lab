# Vulnerability Scan Report — `wpfront-user-role-editor` v4.2.4

- Generated: 2026-07-24 08:13:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5ef07af8f737e4cd4d74051cb974c2bc51989d9462dfa1aa7fb172e474281281`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🟢 likely_true_positive_dataflow | 3 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/class-uninstall.php:143` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-uninstall.php
+++ b/includes/class-uninstall.php
@@ -143 +143 @@
+            // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
             echo "<input type='checkbox' name='$key' $checked />";
```

### 🟠 XSS — `includes/restore/class-restore.php:112` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/restore/class-restore.php
+++ b/includes/restore/class-restore.php
@@ -112 +112 @@
+            // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
             echo "<input type='checkbox' name='$key' $checked />";
```

### 🟠 XSS — `includes/roles/class-roles-list.php:126` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/roles/class-roles-list.php
+++ b/includes/roles/class-roles-list.php
@@ -126 +126 @@
+            // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
             echo "<input type='checkbox' name='$key' $checked />";
```

### 🟠 XSS — `includes/users/class-user-profile.php:357` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/users/class-user-profile.php
+++ b/includes/users/class-user-profile.php
@@ -357 +357 @@
+            // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
             echo "<input type='checkbox' name='$key' $checked />";
```

### 🟠 XSS — `includes/widget/class-widget-permissions.php:324` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/widget/class-widget-permissions.php
+++ b/includes/widget/class-widget-permissions.php
@@ -324 +324 @@
+            // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
             echo "<input type='checkbox' name='$key' $checked />";
```

### 🟢 XSS — `includes/class-utils.php:145` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $message)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-utils.php
+++ b/includes/class-utils.php
@@ -145 +145 @@
+// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 <strong><?php echo $message; ?></strong>
```

### 🟢 SQLI — `includes/settings/entity-options.php:116` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $option_name)]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/includes/settings/entity-options.php
+++ b/includes/settings/entity-options.php
@@ -116 +116 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $value )   /* never interpolate raw */
 $value = $wpdb->get_row($sql);
```

### 🟢 DESERIALIZE — `includes/settings/entity-options.php:122` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $option_name)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/settings/entity-options.php
+++ b/includes/settings/entity-options.php
@@ -122 +122 @@
+// FIX: json_decode($value) OR unserialize($value, ['allowed_classes' => false])
 $value = maybe_unserialize($value->option_value);
```

### ⚪ HEADER_INJECTION — `includes/users/class-user-switching.php:456` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/users/class-user-switching.php
+++ b/includes/users/class-user-switching.php
@@ -456 +456 @@
+                // FIX: strip CR/LF and sanitize before header( $c_name )
                 setcookie($c_name, $users, 0, SITECOOKIEPATH, COOKIE_DOMAIN, is_ssl(), true);
```

## Cross-verified false positives

### ⚫ XSS — `includes/login-redirect/template-add-edit.php:132` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/login-redirect/template-add-edit.php
+++ b/includes/login-redirect/template-add-edit.php
@@ -132 +132 @@
+                                // FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
                                 echo "<option value='".esc_attr($name)."' data-allowed='".esc_attr($role->allowed)."' $selected>".esc_html($role->display_name)."</option>";
```

### ⚫ XSS — `includes/nav-menu/class-nav-menu-permissions.php:412` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/nav-menu/class-nav-menu-permissions.php
+++ b/includes/nav-menu/class-nav-menu-permissions.php
@@ -412 +412 @@
+            // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
             echo "<input type='checkbox' name='".esc_attr($key)."' $checked />";
```

### ⚫ XSS — `includes/post-type/template-add-edit.php:989` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/post-type/template-add-edit.php
+++ b/includes/post-type/template-add-edit.php
@@ -989 +989 @@
+                        // FIX: esc_html( $obj )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" name="<?php echo esc_attr($obj->txt['name']); ?>" placeholder="<?php echo esc_attr($placeholder); ?>" value="<?php echo esc_attr($txt_value); ?>" data-depends="<?php echo esc_attr($name); ?>" data-depends-on="<?php echo esc_attr($obj->txt['depends_on']); ?>" />
```

### ⚫ XSS — `includes/taxonomies/template-add-edit.php:706` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/taxonomies/template-add-edit.php
+++ b/includes/taxonomies/template-add-edit.php
@@ -706 +706 @@
+                        // FIX: esc_html( $obj )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" name="<?php echo esc_attr($obj->txt['name']); ?>" placeholder="<?php echo esc_attr($placeholder); ?>" value="<?php echo esc_attr($txt_value); ?>" data-depends="<?php echo esc_attr($name); ?>" data-depends-on="<?php echo esc_attr($obj->txt['depends_on']); ?>" />
```

### ⚫ XSS — `includes/users/template-assign.php:122` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/users/template-assign.php
+++ b/includes/users/template-assign.php
@@ -122 +122 @@
+            // FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" id="assign-users-list-hidden" name="assign-user-id" value="<?php echo esc_attr($user_id); ?>">
```

---

```
======================================
Round Summary

Target:          wpfront-user-role-editor
Version:         4.2.4
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 5
Root Cause:      echo "<input type='checkbox' name='$key' $checked />";
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
