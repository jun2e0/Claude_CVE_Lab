# Vulnerability Scan Report — `extensions-for-cf7` v3.4.3

- Generated: 2026-08-06 01:23:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c7a292e6ca5834266bcc3b1b30a1b4b0ea4c2033ab03f3dda3dc673ebe834223`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 9 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `admin/include/class.cf7-mailchimp-map.php:417` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/include/class.cf7-mailchimp-map.php
+++ b/admin/include/class.cf7-mailchimp-map.php
@@ -417 +417 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'extcf7_mcmp_'.$args->id(), $globalarray );
```

### 🟢 XSS — `admin/include/class.cf7-range-slider.php:203` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/include/class.cf7-range-slider.php
+++ b/admin/include/class.cf7-range-slider.php
@@ -203 +203 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->get_style($form_styler_meta, $current_form->id()); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/include/class.cf7-mailchimp-map.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:extcf7_mailchimp_map`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax mailchimp_map() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/template/conditional-setting.php:24` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=htcf7ext_opt)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/template/general-options-layout.php:13` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=htcf7ext_opt)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/template/general-options-layout.php:22` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=htcf7ext_opt)

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `admin/include/class.form-data-store.php:15` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in extcf7_db_before_send_mail (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/class.form-data-store.php:19` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in extcf7_submit (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `admin/include/class.cf7-range-slider.php:192` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=extcf7_range_slider, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `admin/include/class.cf7-signature.php:78` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=extcf7_signature, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/helper-functions.php:226` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=extcf7_unread_count, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/include/class.cf7-mailchimp-map.php:69` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler mailchimp_map is [ANY-LOGGED-IN? | CRITICAL] with guard=extcf7_mailchimp_map_active_nonce and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/include/class.cf7-form-data-list.php:423` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/include/class.cf7-form-data-list.php
+++ b/admin/include/class.cf7-form-data-list.php
@@ -423 +423 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         echo "<a href='".esc_attr($_SERVER['REQUEST_URI'])."&download_csv=true&nonce=".esc_attr($csv_nonce)."'class='button'>";
```

### ⚫ XSS — `admin/include/class.cf7-form-data-list.php:428` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/include/class.cf7-form-data-list.php
+++ b/admin/include/class.cf7-form-data-list.php
@@ -428 +428 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         echo "<a href='".esc_attr($_SERVER['REQUEST_URI'])."&download_excel=true&nonce=".esc_attr($excel_nonce)."'class='button'>";
```

### ⚫ XSS — `admin/settings-panel/includes/templates/dashboard-submissions.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings-panel/includes/templates/dashboard-submissions.php
+++ b/admin/settings-panel/includes/templates/dashboard-submissions.php
@@ -13 +13 @@
+    // FIX: esc_html( $contact_form_title )   /* or esc_attr / wp_kses_post depending on context */
     <div><?php esc_html_e("Email List ", "cf7-extensions"); echo esc_html($contact_form_title); ?></div>
```

---

```
======================================
Round Summary

Target:          extensions-for-cf7
Version:         3.4.3
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 3
Root Cause:      update_option( 'extcf7_mcmp_'.$args->id(), $globalarray );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
