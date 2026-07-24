# Vulnerability Scan Report — `woocommerce-ajax-filters` v3.2.0.3

- Generated: 2026-07-24 08:51:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0ef32a60cc3f07925f350209684b01cb8ed1a0a1b0ef44f5510c6f01c30bd80e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 7 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/widget_functions.php:161` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/widget_functions.php
+++ b/includes/widget_functions.php
@@ -161 +161 @@
+        // FIX: esc_html( $br_product_filter )   /* or esc_attr / wp_kses_post depending on context */
         echo self::color_image_view($br_product_filter, $_POST['type'], true);
```

### 🟠 XSS — `includes/widget_functions.php:167` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/widget_functions.php
+++ b/includes/widget_functions.php
@@ -167 +167 @@
+        // FIX: esc_html( $br_product_filter )   /* or esc_attr / wp_kses_post depending on context */
         echo self::include_exclude_view($br_product_filter);
```

### 🔵 XSS — `berocket/includes/error_notices.php:48` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/error_notices.php
+++ b/berocket/includes/error_notices.php
@@ -48 +48 @@
+            // FIX: esc_html( $plugin_id )   /* or esc_attr / wp_kses_post depending on context */
             echo self::get_plugin_error_html($plugin_id);
```

### 🔵 RCE — `includes/wizard.php:588` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches call_user_func, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/wizard.php
+++ b/includes/wizard.php
@@ -588 +588 @@
+                // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $plugins_to_install[$plugin_slug] ) + allowlist
                 call_user_func($plugins_to_install[$plugin_slug]['update_option_func']);
```

### ⚪ XSS — `berocket/includes/admin/import_export.php:226` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/admin/import_export.php
+++ b/berocket/includes/admin/import_export.php
@@ -226 +226 @@
+            // FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
             <input name="nonce" type="hidden" value="<?php echo $nonce; ?>">
```

### ⚪ XSS — `berocket/includes/admin/import_export.php:267` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/admin/import_export.php
+++ b/berocket/includes/admin/import_export.php
@@ -267 +267 @@
+                // FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="nonce" type="hidden" value="<?php echo $nonce; ?>">
```

### ⚪ XSS — `berocket/includes/admin_notices.php:1345` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/admin_notices.php
+++ b/berocket/includes/admin_notices.php
@@ -1345 +1345 @@
+                    // FIX: esc_html( $plugin['id'] )   /* or esc_attr / wp_kses_post depending on context */
                     <div class="notice notice-info berocket-rate-stars berocket-rate-stars-block berocket-rate-stars-<?php echo $plugin['id']; ?>">
```

### ⚪ XSS — `berocket/includes/custom_post.php:263` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/custom_post.php
+++ b/berocket/includes/custom_post.php
@@ -263 +263 @@
+                            // FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
                             echo '<option value="'.$post_id.'">(ID: '.$post_id.') '.get_the_title($post_id).'</option>';
```

### ⚪ XSS — `includes/wizard.php:1084` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wizard.php
+++ b/includes/wizard.php
@@ -1084 +1084 @@
+                        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                         echo $this->display_filter_template($filter_slug, $filter_data);
```

### ⚪ XSS — `includes/wizard.php:1111` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wizard.php
+++ b/includes/wizard.php
@@ -1111 +1111 @@
+                                     // FIX: esc_html( $sidebar['id'] )   /* or esc_attr / wp_kses_post depending on context */
                                      <option value="<?php echo ucwords( $sidebar['id'] ); ?>">
```

### ⚪ XSS — `includes/wizard.php:1112` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wizard.php
+++ b/includes/wizard.php
@@ -1112 +1112 @@
+                                          // FIX: esc_html( $sidebar['name'] )   /* or esc_attr / wp_kses_post depending on context */
                                           <?php echo ucwords( $sidebar['name'] ); ?>
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/fix-variation-attribute.php:5` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:brapf_fix_varattr`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_update() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/wizard.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:brapf_wizard_install_plugin`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wizard_install_single_plugin() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/wizard.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:brapf_wizard_create_filter`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wizard_create_single_filter() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woocommerce-ajax-filters
Version:         3.2.0.3
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      14  FalsePositives(x-verified): 0
Root Cause:      echo self::color_image_view($br_product_filter, $_POST['type'], true);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
