# Vulnerability Scan Report — `borderless` v1.7.5

- Generated: 2026-07-23 12:15:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f0abce62473f642c675ae465afb771e289b98267013c755913f4f6a18b5f3322`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/admin/api-settings.php:126` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/api-settings.php
+++ b/includes/admin/api-settings.php
@@ -126 +126 @@
+            // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
             <a href="?page=borderless-global-settings&tab=integrations" class="nav-tab <?php echo $active_tab == 'integrations' ? 'nav-tab-active' : ''; ?>">Integrations</a>
```

### 🟠 FILE_UPLOAD — `includes/library/inc/Helpers.php:319` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/library/inc/Helpers.php
+++ b/includes/library/inc/Helpers.php
@@ -319 +319 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			wp_handle_upload( $_FILES['content_file'], $upload_overrides ) :
```

### 🟠 FILE_UPLOAD — `includes/library/inc/Helpers.php:323` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/library/inc/Helpers.php
+++ b/includes/library/inc/Helpers.php
@@ -323 +323 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			wp_handle_upload( $_FILES['widget_file'], $upload_overrides ) :
```

### 🟠 FILE_UPLOAD — `includes/library/inc/Helpers.php:327` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/library/inc/Helpers.php
+++ b/includes/library/inc/Helpers.php
@@ -327 +327 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			wp_handle_upload( $_FILES['customizer_file'], $upload_overrides ) :
```

### 🟠 FILE_UPLOAD — `includes/library/inc/Helpers.php:331` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/library/inc/Helpers.php
+++ b/includes/library/inc/Helpers.php
@@ -331 +331 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			wp_handle_upload( $_FILES['redux_file'], $upload_overrides ) :
```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/elementor/helper.php:85` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismissed_promotional_notice_handler`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax promotional_notice_dismiss_handler() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          borderless
Version:         1.7.5
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      <a href="?page=borderless-global-settings&tab=integrations" class="nav-tab <?php
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
