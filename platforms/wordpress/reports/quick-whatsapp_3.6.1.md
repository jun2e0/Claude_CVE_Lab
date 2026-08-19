# Vulnerability Scan Report — `quick-whatsapp` v3.6.1

- Generated: 2026-08-19 14:52:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8a57dbc5aebad5ec5841d84f99f2efdbf4a7346c89390731b3512226b07dd4e9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 18 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `form.php:609` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/form.php
+++ b/form.php
@@ -609 +609 @@
+  // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
   update_option('quickwhatsappbutton_style', sanitize_text_field($_POST['quickwhatsappbutton_style']) );
```

### 🟠 OPTIONS_WRITE — `form.php:620` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/form.php
+++ b/form.php
@@ -620 +620 @@
+  // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
   update_option('quickwhatsapp', sanitize_text_field($_POST['quickwhatsapp']) );
```

### 🟠 OPTIONS_WRITE — `form.php:630` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/form.php
+++ b/form.php
@@ -630 +630 @@
+  // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
   update_option('quickwhatsappbutton', sanitize_text_field($_POST['quickwhatsappbutton']) );
```

### 🟠 OPTIONS_WRITE — `form.php:640` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/form.php
+++ b/form.php
@@ -640 +640 @@
+  // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
   update_option('quickwhatsappsharing', sanitize_text_field($_POST['quickwhatsappsharing']) );
```

### 🟠 OPTIONS_WRITE — `form.php:651` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/form.php
+++ b/form.php
@@ -651 +651 @@
+  // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
   update_option('quickwhatsapps_afteraddtocartbutton', sanitize_text_field($_POST['quickwhatsapps_afteraddtocartbutton']) );
```

### 🟠 OPTIONS_WRITE — `form.php:663` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/form.php
+++ b/form.php
@@ -663 +663 @@
+  // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
   update_option('quickwhatsapps_onlineoffline_status', sanitize_text_field($_POST['quickwhatsapps_onlineoffline_status']) );
```

### 🟠 OPTIONS_WRITE — `form.php:674` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/form.php
+++ b/form.php
@@ -674 +674 @@
+  // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
   update_option('quickwhatsapps_floatingbutton_status', sanitize_text_field($_POST['quickwhatsapps_floatingbutton_status']) );
```

### 🟠 OPTIONS_WRITE — `form.php:685` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/form.php
+++ b/form.php
@@ -685 +685 @@
+  // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
   update_option('quickwhatsapps_chatbutton_status', sanitize_text_field($_POST['quickwhatsapps_chatbutton_status']) );
```

### 🟠 OPTIONS_WRITE — `form.php:695` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/form.php
+++ b/form.php
@@ -695 +695 @@
+  // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
   update_option('quickwhatsappsharebutton', sanitize_text_field($_POST['quickwhatsappsharebutton']) );
```

### 🟠 OPTIONS_WRITE — `form.php:707` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/form.php
+++ b/form.php
@@ -707 +707 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('quickwhatsapps_floation_posi_rechts_nach_links', sanitize_text_field($_POST['quickwhatsapps_floation_posi_rechts_nach_links']) );
```

### 🟠 OPTIONS_WRITE — `form.php:708` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/form.php
+++ b/form.php
@@ -708 +708 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('quickwhatsapps_floating_posi_unten_nach_oben', sanitize_text_field($_POST['quickwhatsapps_floating_posi_unten_nach_oben']) );
```

### 🟠 OPTIONS_WRITE — `form.php:721` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/form.php
+++ b/form.php
@@ -721 +721 @@
+  // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
   update_option('quickwhatsapps_greetings', sanitize_text_field($_POST['quickwhatsapps_greetings']) );
```

### 🟠 OPTIONS_WRITE — `form.php:731` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/form.php
+++ b/form.php
@@ -731 +731 @@
+  // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
   update_option('quickwhatsapps_groupelink', sanitize_text_field($_POST['quickwhatsapps_groupelink']) );
```

### 🟠 OPTIONS_WRITE — `form.php:740` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/form.php
+++ b/form.php
@@ -740 +740 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option('quickwhatsapps_groupelink2', sanitize_text_field($_POST['quickwhatsapps_groupelink2']) );
```

### 🟠 OPTIONS_WRITE — `form.php:749` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/form.php
+++ b/form.php
@@ -749 +749 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option('quickwhatsapps_groupelink3', sanitize_text_field($_POST['quickwhatsapps_groupelink3']) );
```

### 🟠 OPTIONS_WRITE — `form.php:778` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/form.php
+++ b/form.php
@@ -778 +778 @@
+  // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
   update_option('quickwhatsapps_groupelink_imgurl', sanitize_text_field($_POST['quickwhatsapps_groupelink_imgurl']) );
```

### 🟠 OPTIONS_WRITE — `form.php:787` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/form.php
+++ b/form.php
@@ -787 +787 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option('quickwhatsapps_groupelink_imgurl2', sanitize_text_field($_POST['quickwhatsapps_groupelink_imgurl2']) );
```

### 🟠 OPTIONS_WRITE — `form.php:796` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/form.php
+++ b/form.php
@@ -796 +796 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option('quickwhatsapps_groupelink_imgurl3', sanitize_text_field($_POST['quickwhatsapps_groupelink_imgurl3']) );
```

### 🟢 XSS — `whatsapp-floating-button.php:48` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/whatsapp-floating-button.php
+++ b/whatsapp-floating-button.php
@@ -48 +48 @@
+// FIX: esc_html( $whatsapp_floating_button )   /* or esc_attr / wp_kses_post depending on context */
 echo $whatsapp_floating_button;
```

---

```
======================================
Round Summary

Target:          quick-whatsapp
Version:         3.6.1
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      19  FalsePositives(x-verified): 0
Root Cause:      update_option('quickwhatsappbutton_style', sanitize_text_field($_POST['quickwhat
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
