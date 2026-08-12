# Vulnerability Scan Report — `comment-form-js-validation` v1.2

- Generated: 2026-08-12 22:31:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `be62b49858d0812c3f8956259f4174a8cba97ce1a11f4e8382b73a5cde070763`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/admin/class-comment-form-js-validation-admin.php:54` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-comment-form-js-validation-admin.php
+++ b/includes/admin/class-comment-form-js-validation-admin.php
@@ -54 +54 @@
-                <a href="?page=comment-form-jv-setting&tab=nv_cfjv_message" class="nav-tab <?php echo $active_tab == 'nv_cfjv_message' ? 'nav-tab-active' : ''; ?>">Validation Message</a>  
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
+                <a href="?page=comment-form-jv-setting&tab=nv_cfjv_message" class="nav-tab <?php echo $active_tab == 'nv_cfjv_message' ? 'nav-tab-active' : ''; ?>">Validation Message</a>
```

### 🟠 XSS — `includes/admin/class-comment-form-js-validation-admin.php:55` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-comment-form-js-validation-admin.php
+++ b/includes/admin/class-comment-form-js-validation-admin.php
@@ -55 +55 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=comment-form-jv-setting&tab=nv_cfjv_captch" class="nav-tab <?php echo $active_tab == 'nv_cfjv_captch' ? 'nav-tab-active' : ''; ?>">Google Captcha</a>
```

### 🟠 XSS — `includes/admin/class-comment-form-js-validation-admin.php:56` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-comment-form-js-validation-admin.php
+++ b/includes/admin/class-comment-form-js-validation-admin.php
@@ -56 +56 @@
+                 // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                  <a href="?page=comment-form-jv-setting&tab=nv_cfjv_help" class="nav-tab <?php echo $active_tab == 'nv_cfjv_help' ? 'nav-tab-active' : ''; ?>">Help & Info</a>
```

---

```
======================================
Round Summary

Target:          comment-form-js-validation
Version:         1.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      <a href="?page=comment-form-jv-setting&tab=nv_cfjv_message" class="nav-tab <?php
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
