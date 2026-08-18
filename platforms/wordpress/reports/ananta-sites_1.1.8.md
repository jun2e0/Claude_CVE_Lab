# Vulnerability Scan Report — `ananta-sites` v1.1.8

- Generated: 2026-08-18 07:43:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1cf5396e90fa4fba64746b152f72aef195532a2a2c2fa95bb6765c4b61bee1b5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🔶 FILE_UPLOAD — `includes/class-ananta-sites.php:242` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in init_import (reach=AJAX-AUTH) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/partials/ananta-sites-admin-display.php:182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/ananta-sites-admin-display.php
+++ b/admin/partials/ananta-sites-admin-display.php
@@ -182 +182 @@
+                                // FIX: esc_html( $_GET['editor'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <?php echo ($_GET['editor'] == 'elementor') ? esc_html('Elementor','ananta-sites') : esc_html('Block Editor','ananta-sites'); ?>
```

### ⚫ XSS — `admin/partials/ananta-sites-admin-display.php:406` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/ananta-sites-admin-display.php
+++ b/admin/partials/ananta-sites-admin-display.php
@@ -406 +406 @@
+                                // FIX: esc_html( $_GET['editor'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <?php echo ($_GET['editor'] == 'elementor') ? esc_html('Elementor','ananta-sites') : esc_html('Block Editor','ananta-sites'); ?>
```

### ⚫ XSS — `admin/partials/ananta-sites-admin-display.php:623` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/ananta-sites-admin-display.php
+++ b/admin/partials/ananta-sites-admin-display.php
@@ -623 +623 @@
+                        // FIX: esc_html( $_GET['theme_id'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="hidden" id="theme_id" value="<?php echo esc_attr(absint($_GET['theme_id'])); ?>" />
```

### ⚫ XSS — `admin/partials/ananta-sites-admin-display.php:779` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/ananta-sites-admin-display.php
+++ b/admin/partials/ananta-sites-admin-display.php
@@ -779 +779 @@
+            // FIX: esc_html( $_GET['preview_url'] )   /* or esc_attr / wp_kses_post depending on context */
             <iframe class="prframe" src="<?php echo esc_url( sanitize_url( $_GET['preview_url'] ) ); ?>"></iframe>
```

### ⚫ XSS — `admin/partials/ananta-sites-admin-display.php:796` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/ananta-sites-admin-display.php
+++ b/admin/partials/ananta-sites-admin-display.php
@@ -796 +796 @@
+                    // FIX: esc_html( $_GET['theme_id'] )   /* or esc_attr / wp_kses_post depending on context */
                     <a href="<?php echo esc_url(add_query_arg(['step' => 2, 'theme_id'=> absint($_GET['theme_id']), 'preview_url' => $preview_url])); ?>" class="btn import_btn">
```

---

```
======================================
Round Summary

Target:          ananta-sites
Version:         1.1.8
Finding:         file_upload via NO-EXT-CHECK
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 5
Root Cause:      no whitelist and no blacklist in this function
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
