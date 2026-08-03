# Vulnerability Scan Report — `dynamic-widgets` v1.6.6

- Generated: 2026-08-03 03:00:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8a4c3a4773e387c46c8cbd869ef766ea6e790bb33b8a9dba6d08709678d84df7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 2 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟠 XSS — `mods/pages_module.php:117` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/mods/pages_module.php
+++ b/mods/pages_module.php
@@ -117 +117 @@
+					// FIX: esc_html( $tax_type )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<input type="hidden" id="page-tax_' . $tax_type->name . '_act" name="page-tax_' . $tax_type->name . '_act" value="' . implode(',', $opt_tax->act) . '" />';
```

### 🟠 XSS — `mods/pages_module.php:119` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/mods/pages_module.php
+++ b/mods/pages_module.php
@@ -119 +119 @@
+						// FIX: esc_html( $tax_type )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<input type="hidden" id="page-tax_' . $tax_type->name . '_childs_act" name="page-tax_' . $tax_type->name . '_childs_act" value="' . implode(',', $opt_tax_childs->act) . '" />';
```

### 🟡 SQLI — `dynwid_admin_save.php:88` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/dynwid_admin_save.php
+++ b/dynwid_admin_save.php
@@ -88 +88 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 $count = $GLOBALS['wpdb']->get_var($query);
```

### 🟡 SQLI — `dynwid_admin_save.php:98` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/dynwid_admin_save.php
+++ b/dynwid_admin_save.php
@@ -98 +98 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $GLOBALS['wpdb']->get_results($query);
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `dynwid_admin_save.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/dynwid_admin_save.php
+++ b/dynwid_admin_save.php
@@ -29 +29 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 					wp_redirect($_SERVER['REQUEST_URI'] . '&work=none');
```

### ⚫ OPEN_REDIRECT — `dynwid_admin_save.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/dynwid_admin_save.php
+++ b/dynwid_admin_save.php
@@ -42 +42 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 			wp_redirect($_SERVER['REQUEST_URI'] . '&work=none');
```

### ⚫ OPEN_REDIRECT — `dynwid_admin_save.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/dynwid_admin_save.php
+++ b/dynwid_admin_save.php
@@ -61 +61 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 				wp_redirect($_SERVER['REQUEST_URI'] . '&work=nonedate');
```

### ⚫ OPEN_REDIRECT — `dynwid_admin_save.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/dynwid_admin_save.php
+++ b/dynwid_admin_save.php
@@ -69 +69 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 		wp_redirect($_SERVER['REQUEST_URI'] . '&work=none');
```

### ⚫ OPEN_REDIRECT — `dynwid_admin_save.php:75` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/dynwid_admin_save.php
+++ b/dynwid_admin_save.php
@@ -75 +75 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 		wp_redirect($_SERVER['REQUEST_URI'] . '&work=none');
```

### ⚫ OPEN_REDIRECT — `dynwid_admin_save.php:81` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/dynwid_admin_save.php
+++ b/dynwid_admin_save.php
@@ -81 +81 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 		wp_redirect($_SERVER['REQUEST_URI'] . '&work=none');
```

### ⚫ XSS — `dynwid_admin_overview.php:153` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/dynwid_admin_overview.php
+++ b/dynwid_admin_overview.php
@@ -153 +153 @@
+// FIX: esc_html( $_GET['page_limit'] )   /* or esc_attr / wp_kses_post depending on context */
 <b><?php _e('Page limit', DW_L10N_DOMAIN) ?></b>: <input type="text" name="page_limit" value="<?php echo ( isset($_GET['page_limit']) ) ? intval( sanitize_text_field($_GET['page_limit']) ) : DW_PAGE_LIMIT; ?>" style="width:50px" maxlength="4" /> <input class="button-primary" type="submit" value="<?php _e('Save'); ?>" />
```

---

```
======================================
Round Summary

Target:          dynamic-widgets
Version:         1.6.6
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 7
Root Cause:      echo '<input type="hidden" id="page-tax_' . $tax_type->name . '_act" name="page-
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
