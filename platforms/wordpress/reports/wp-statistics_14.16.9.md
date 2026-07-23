# Vulnerability Scan Report — `wp-statistics` v14.16.9

- Generated: 2026-07-23 01:35:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `019f887c68967c04201fba57a3ebd3c4c4baeef16cb8090d27d488f2a61d8d85`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

## Cross-verified false positives

### ⚫ XSS — `includes/admin/templates/header.php:84` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/templates/header.php
+++ b/includes/admin/templates/header.php
@@ -84 +84 @@
+            // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
             <a href="<?php echo esc_url(admin_url('admin.php?page=wps_settings_page')); ?>" title="<?php esc_html_e('Settings', 'wp-statistics'); ?>" class="settings <?php if (isset($_GET['page']) && $_GET['page'] === 'wps_settings_page') {
```

### ⚫ XSS — `includes/admin/templates/layout/partials/menu-link.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/templates/layout/partials/menu-link.php
+++ b/includes/admin/templates/layout/partials/menu-link.php
@@ -41 +41 @@
+                    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                     <a class="<?php echo isset($_GET['page']) && $_GET['page'] === $sub_item['slug'] ? 'active' : '' ?>" href="<?php echo esc_url(admin_url('admin.php?page=' . $sub_item['slug'])); ?>">
```

### ⚫ OPEN_REDIRECT — `src/Service/Database/Migrations/Queue/QueueManager.php:207` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Service/Database/Migrations/Queue/QueueManager.php
+++ b/src/Service/Database/Migrations/Queue/QueueManager.php
@@ -207 +207 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $redirectUrl, home_url() ) )
         wp_redirect(esc_url_raw($redirectUrl));
```

---

```
======================================
Round Summary

Target:          wp-statistics
Version:         14.16.9
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
