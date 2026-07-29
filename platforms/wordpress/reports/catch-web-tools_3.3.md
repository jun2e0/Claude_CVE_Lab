# Vulnerability Scan Report — `catch-web-tools` v3.3

- Generated: 2026-07-29 03:59:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `636e5d30a1f92bd6134f99fcd399118c0a7c964cb971758d697f8b4948ca1725`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 8 |

## Cross-verified false positives

### ⚫ XSS — `admin/modules/navigation.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/modules/navigation.php
+++ b/admin/modules/navigation.php
@@ -13 +13 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <a class="nav-tab <?php echo (isset($_GET['page']) && 'catch-web-tools' == $_GET['page']) ? 'nav-tab-active' : '' ?>" id="dashboard-tab" href="<?php echo esc_url(admin_url('admin.php?page=catch-web-tools')); ?>"><?php esc_html_e('Dashboard', 'catch-web-tools'); ?></a>
```

### ⚫ XSS — `admin/modules/navigation.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/modules/navigation.php
+++ b/admin/modules/navigation.php
@@ -14 +14 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <a class="nav-tab <?php echo (isset($_GET['page']) && 'catch-web-tools-webmasters' == $_GET['page']) ? 'nav-tab-active' : '' ?>" id="webmaster-tool-tab" href="<?php echo esc_url(admin_url('admin.php?page=catch-web-tools-webmasters')); ?>"><?php esc_html_e('Webmaster Tools', 'catch-web-tools'); ?></a>
```

### ⚫ XSS — `admin/modules/navigation.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/modules/navigation.php
+++ b/admin/modules/navigation.php
@@ -15 +15 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <a class="nav-tab <?php echo (isset($_GET['page']) && 'catch-web-tools-catch-ids' == $_GET['page']) ? 'nav-tab-active' : '' ?>" id="catch-ids-tab" href="<?php echo esc_url(admin_url('admin.php?page=catch-web-tools-catch-ids')); ?>"><?php esc_html_e('Catch IDs', 'catch-web-tools'); ?></a>
```

### ⚫ XSS — `admin/modules/navigation.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/modules/navigation.php
+++ b/admin/modules/navigation.php
@@ -17 +17 @@
+        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <a class="nav-tab <?php echo (isset($_GET['page']) && 'catch-web-tools-custom-css' == $_GET['page']) ? 'nav-tab-active' : '' ?>" id="custom-css-tab" href="<?php echo esc_url(admin_url('admin.php?page=catch-web-tools-custom-css')); ?>"><?php esc_html_e('Custom CSS', 'catch-web-tools'); ?></a>
```

### ⚫ XSS — `admin/modules/navigation.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/modules/navigation.php
+++ b/admin/modules/navigation.php
@@ -19 +19 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <a class="nav-tab <?php echo (isset($_GET['page']) && 'catch-web-tools-social-icons' == $_GET['page']) ? 'nav-tab-active' : '' ?>" id="social-icons-tab" href="<?php echo esc_url(admin_url('admin.php?page=catch-web-tools-social-icons')); ?>"><?php esc_html_e('Social Icons', 'catch-web-tools'); ?></a>
```

### ⚫ XSS — `admin/modules/navigation.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/modules/navigation.php
+++ b/admin/modules/navigation.php
@@ -20 +20 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <a class="nav-tab <?php echo (isset($_GET['page']) && 'catch-web-tools-opengraph' == $_GET['page']) ? 'nav-tab-active' : '' ?>" id="opengraph-tab" href="<?php echo esc_url(admin_url('admin.php?page=catch-web-tools-opengraph')); ?>"><?php esc_html_e('Open Graph', 'catch-web-tools'); ?></a>
```

### ⚫ XSS — `admin/modules/navigation.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/modules/navigation.php
+++ b/admin/modules/navigation.php
@@ -21 +21 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <a class="nav-tab <?php echo (isset($_GET['page']) && 'catch-web-tools-seo' == $_GET['page']) ? 'nav-tab-active' : '' ?>" id="seo-tab" href="<?php echo esc_url(admin_url('admin.php?page=catch-web-tools-seo')); ?>"><?php esc_html_e('SEO', 'catch-web-tools'); ?></a>
```

### ⚫ XSS — `admin/modules/navigation.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/modules/navigation.php
+++ b/admin/modules/navigation.php
@@ -22 +22 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <a class="nav-tab <?php echo (isset($_GET['page']) && 'catch-web-tools-to-top' == $_GET['page']) ? 'nav-tab-active' : '' ?>" id="to-top-tab" href="<?php echo esc_url(admin_url('admin.php?page=catch-web-tools-to-top')); ?>"><?php esc_html_e('To Top', 'catch-web-tools'); ?></a>
```

---

```
======================================
Round Summary

Target:          catch-web-tools
Version:         3.3
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 8
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
