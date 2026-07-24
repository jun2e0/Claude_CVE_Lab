# Vulnerability Scan Report — `ays-popup-box` v6.3.6

- Generated: 2026-07-24 08:34:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6b802aac9c110132017455af7138935b65d3a9dc1083e8a348ba9296914e972b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 9 |

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `admin/partials/ays-pb-admin-display.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/partials/ays-pb-admin-display.php
+++ b/admin/partials/ays-pb-admin-display.php
@@ -30 +30 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['page'], home_url() ) )
         wp_redirect(add_query_arg('error', 'permissions', admin_url('admin.php?page=' . sanitize_text_field($_REQUEST['page']))));
```

### ⚫ OPEN_REDIRECT — `admin/partials/ays-pb-admin-display.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/partials/ays-pb-admin-display.php
+++ b/admin/partials/ays-pb-admin-display.php
@@ -36 +36 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['page'], home_url() ) )
         wp_redirect(add_query_arg('error', 'nonce', admin_url('admin.php?page=' . sanitize_text_field($_REQUEST['page']))));
```

### ⚫ OPEN_REDIRECT — `admin/partials/ays-pb-admin-display.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/partials/ays-pb-admin-display.php
+++ b/admin/partials/ays-pb-admin-display.php
@@ -46 +46 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['page'], home_url() ) )
         wp_redirect(add_query_arg('error', 'permissions', admin_url('admin.php?page=' . sanitize_text_field($_REQUEST['page']))));
```

### ⚫ OPEN_REDIRECT — `admin/partials/ays-pb-admin-display.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/partials/ays-pb-admin-display.php
+++ b/admin/partials/ays-pb-admin-display.php
@@ -52 +52 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['page'], home_url() ) )
         wp_redirect(add_query_arg('error', 'nonce', admin_url('admin.php?page=' . sanitize_text_field($_REQUEST['page']))));
```

### ⚫ OPEN_REDIRECT — `admin/partials/ays-pb-admin-display.php:58` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/partials/ays-pb-admin-display.php
+++ b/admin/partials/ays-pb-admin-display.php
@@ -58 +58 @@
+    // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['page'], home_url() ) )
     wp_redirect(add_query_arg('success', 'status_changed', admin_url('admin.php?page=' . sanitize_text_field($_REQUEST['page']))));
```

### ⚫ XSS — `admin/partials/ays-pb-admin-display.php:88` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/ays-pb-admin-display.php
+++ b/admin/partials/ays-pb-admin-display.php
@@ -88 +88 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo sprintf( '<a href="?page=%s&action=%s" class="page-title-action button-primary ays-pb-add-new-button-new-design"> %s ' . esc_html__( "Add New", "ays-popup-box" ) . '</a>', esc_attr( $_REQUEST['page'] ), 'add', $plus_icon_svg );
```

### ⚫ XSS — `admin/partials/ays-pb-categories-display.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/ays-pb-categories-display.php
+++ b/admin/partials/ays-pb-categories-display.php
@@ -33 +33 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo sprintf('<a href="?page=%s&action=%s" class="page-title-action button-primary ays-pb-add-new-button-new-design"> %s ' . esc_html__('Add New', "ays-popup-box") . '</a>', esc_attr($_REQUEST['page']), 'add', $plus_icon_svg);
```

### ⚫ XSS — `admin/partials/ays-pb-categories-display.php:58` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/ays-pb-categories-display.php
+++ b/admin/partials/ays-pb-categories-display.php
@@ -58 +58 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo sprintf('<a href="?page=%s&action=%s" class="page-title-action button-primary ays-pb-add-new-button-new-design"> %s ' . esc_html__('Add New', "ays-popup-box") . '</a>', esc_attr($_REQUEST['page']), 'add', $plus_icon_svg);
```

### ⚫ XSS — `includes/lists/class-ays-pb-list-table.php:1020` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/lists/class-ays-pb-list-table.php
+++ b/includes/lists/class-ays-pb-list-table.php
@@ -1020 +1020 @@
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <a href="?page=<?php echo esc_attr($_REQUEST['page']); ?>" class="button ays-pb-clear-filters action"><?php echo esc_html__("Clear filters", "ays-popup-box"); ?></a>
```

---

```
======================================
Round Summary

Target:          ays-popup-box
Version:         6.3.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 9
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
