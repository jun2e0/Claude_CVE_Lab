# Vulnerability Scan Report — `wp-all-import` v4.1.1

- Generated: 2026-07-24 13:27:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `90f11bf14b9b1a2a2573821367bbb8305191efd882412ab3bdbba4d361bb0297`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 11 |

## Cross-verified false positives

### ⚫ LFI — `controllers/admin/settings.php:597` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches fopen, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/controllers/admin/settings.php
+++ b/controllers/admin/settings.php
@@ -597 +597 @@
+				// FIX: use an allowlist; validate_file($in) and restrict to a known base dir
 				$in = fopen("php://input", "rb");
```

### ⚫ OPEN_REDIRECT — `controllers/admin/import.php:1706` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/admin/import.php
+++ b/controllers/admin/import.php
@@ -1706 +1706 @@
+						// FIX: wp_safe_redirect( wp_validate_redirect( $args, home_url() ) )
 						wp_redirect(esc_url_raw(add_query_arg( $args + array_intersect_key($_GET, array_flip($this->baseUrlParamNames)) ,admin_url('admin.php'))));
```

### ⚫ XSS — `controllers/admin/import.php:2324` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/admin/import.php
+++ b/controllers/admin/import.php
@@ -2324 +2324 @@
+						// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 						wp_redirect(esc_url_raw(add_query_arg(array('page' => 'pmxi-admin-manage', 'pmxi_nt' => urlencode(__('Configuration updated', 'wp-all-import'))) + array_intersect_key($_GET, array_flip($this->baseUrlParamNames)), admin_url('admin.php')))); die();
```

### ⚫ OPEN_REDIRECT — `controllers/admin/import.php:2324` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/admin/import.php
+++ b/controllers/admin/import.php
@@ -2324 +2324 @@
+						// FIX: wp_safe_redirect( wp_validate_redirect( $_GET, home_url() ) )
 						wp_redirect(esc_url_raw(add_query_arg(array('page' => 'pmxi-admin-manage', 'pmxi_nt' => urlencode(__('Configuration updated', 'wp-all-import'))) + array_intersect_key($_GET, array_flip($this->baseUrlParamNames)), admin_url('admin.php')))); die();
```

### ⚫ LFI — `controllers/admin/settings.php:572` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/admin/settings.php
+++ b/controllers/admin/settings.php
@@ -572 +572 @@
+					// FIX: use an allowlist; validate_file($in) and restrict to a known base dir
 					$in = fopen(realpath($_FILES['async-upload']['tmp_name']), "rb");
```

### ⚫ XSS — `controllers/controller.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/controller.php
+++ b/controllers/controller.php
@@ -53 +53 @@
+				// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 				wp_redirect(preg_replace('|^http://|', 'https://', esc_url_raw(wp_unslash($_SERVER['REQUEST_URI'] ?? '')))); die();
```

### ⚫ OPEN_REDIRECT — `controllers/controller.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/controller.php
+++ b/controllers/controller.php
@@ -53 +53 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 				wp_redirect(preg_replace('|^http://|', 'https://', esc_url_raw(wp_unslash($_SERVER['REQUEST_URI'] ?? '')))); die();
```

### ⚫ XSS — `controllers/controller.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/controller.php
+++ b/controllers/controller.php
@@ -56 +56 @@
+				// FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
 				wp_redirect('https://' . sanitize_text_field(wp_unslash($_SERVER['HTTP_HOST'] ?? '')) . esc_url_raw(wp_unslash($_SERVER['REQUEST_URI'] ?? ''))); die();
```

### ⚫ OPEN_REDIRECT — `controllers/controller.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/controller.php
+++ b/controllers/controller.php
@@ -56 +56 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_HOST'], home_url() ) )
 				wp_redirect('https://' . sanitize_text_field(wp_unslash($_SERVER['HTTP_HOST'] ?? '')) . esc_url_raw(wp_unslash($_SERVER['REQUEST_URI'] ?? ''))); die();
```

### ⚫ XSS — `views/admin/import/options/_settings_template.php:255` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/import/options/_settings_template.php
+++ b/views/admin/import/options/_settings_template.php
@@ -255 +255 @@
+									// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 									<button class="button button-primary download_import_template" rel="<?php echo esc_url(add_query_arg(array('page' => 'pmxi-admin-manage', 'id' => intval(isset($_GET['id']) ? $_GET['id'] : ''), 'action' => 'get_template', '_wpnonce' => wp_create_nonce( '_wpnonce-download_template' )), $this->baseUrl)); ?>" style="background-image: none;"><?php esc_html_e('Import Template', 'wp-all-import'); ?></button>
```

### ⚫ XSS — `views/admin/import/options/_settings_template.php:257` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/import/options/_settings_template.php
+++ b/views/admin/import/options/_settings_template.php
@@ -257 +257 @@
+									// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 									<button class="button button-primary download_import_bundle" rel="<?php echo esc_url(add_query_arg(array('page' => 'pmxi-admin-manage', 'id' => intval(isset($_GET['id']) ? $_GET['id'] : ''), 'action' => 'bundle', '_wpnonce' => wp_create_nonce( '_wpnonce-download_bundle' )), $this->baseUrl)); ?>" style="background-image: none;"><?php esc_html_e('Import Bundle', 'wp-all-import'); ?></button>
```

---

```
======================================
Round Summary

Target:          wp-all-import
Version:         4.1.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 11
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
