# Vulnerability Scan Report — `mailoptin` v1.2.78.0

- Generated: 2026-07-23 13:03:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `db15e7f90f49ec8ddc3e114449649755c6b13d1fcff76edca8b88abbccb55d61`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 12 |
| 🟢 likely_true_positive_dataflow | 5 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `src/core/src/Admin/SettingsPage/Connections.php:94` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/core/src/Admin/SettingsPage/Connections.php
+++ b/src/core/src/Admin/SettingsPage/Connections.php
@@ -94 +94 @@
+                        // FIX: esc_html( $all_menu_active )   /* or esc_attr / wp_kses_post depending on context */
                         <a href="<?php echo MAILOPTIN_CONNECTIONS_SETTINGS_PAGE; ?>" class="<?php echo $all_menu_active; ?>">
```

### 🟠 XSS — `src/core/src/Admin/SettingsPage/Connections.php:99` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/core/src/Admin/SettingsPage/Connections.php
+++ b/src/core/src/Admin/SettingsPage/Connections.php
@@ -99 +99 @@
+                        // FIX: esc_html( $emailmarketing_url )   /* or esc_attr / wp_kses_post depending on context */
                         <a href="<?php echo $emailmarketing_url; ?>" class="<?php echo $emailmarketing_menu_active; ?>">
```

### 🟠 XSS — `src/core/src/Admin/SettingsPage/Connections.php:104` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/core/src/Admin/SettingsPage/Connections.php
+++ b/src/core/src/Admin/SettingsPage/Connections.php
@@ -104 +104 @@
+                        // FIX: esc_html( $crm_url )   /* or esc_attr / wp_kses_post depending on context */
                         <a href="<?php echo $crm_url; ?>" class="<?php echo $crm_menu_active; ?>">
```

### 🟠 XSS — `src/core/src/Admin/SettingsPage/Connections.php:109` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/core/src/Admin/SettingsPage/Connections.php
+++ b/src/core/src/Admin/SettingsPage/Connections.php
@@ -109 +109 @@
+                        // FIX: esc_html( $social_url )   /* or esc_attr / wp_kses_post depending on context */
                         <a href="<?php echo $social_url; ?>" class="<?php echo $social_menu_active; ?>">
```

### 🟠 XSS — `src/core/src/Admin/SettingsPage/Connections.php:115` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/core/src/Admin/SettingsPage/Connections.php
+++ b/src/core/src/Admin/SettingsPage/Connections.php
@@ -115 +115 @@
+                        // FIX: esc_html( $analytics_url )   /* or esc_attr / wp_kses_post depending on context */
                         <a href="<?php echo $analytics_url; ?>" class="<?php echo $analytics_menu_active; ?>">
```

### 🟠 XSS — `src/core/src/Admin/SettingsPage/OptinCampaigns.php:99` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/core/src/Admin/SettingsPage/OptinCampaigns.php
+++ b/src/core/src/Admin/SettingsPage/OptinCampaigns.php
@@ -99 +99 @@
+                            // FIX: esc_html( $all_menu_active )   /* or esc_attr / wp_kses_post depending on context */
                             <a href="<?php echo MAILOPTIN_OPTIN_CAMPAIGNS_SETTINGS_PAGE; ?>" class="<?php echo $all_menu_active; ?>">
```

### 🟠 XSS — `src/core/src/Admin/SettingsPage/OptinCampaigns.php:104` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/core/src/Admin/SettingsPage/OptinCampaigns.php
+++ b/src/core/src/Admin/SettingsPage/OptinCampaigns.php
@@ -104 +104 @@
+                            // FIX: esc_html( $lightbox_url )   /* or esc_attr / wp_kses_post depending on context */
                             <a href="<?php echo $lightbox_url; ?>" class="<?php echo $lightbox_menu_active; ?>">
```

### 🟠 XSS — `src/core/src/Admin/SettingsPage/OptinCampaigns.php:109` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/core/src/Admin/SettingsPage/OptinCampaigns.php
+++ b/src/core/src/Admin/SettingsPage/OptinCampaigns.php
@@ -109 +109 @@
+                            // FIX: esc_html( $in_post )   /* or esc_attr / wp_kses_post depending on context */
                             <a href="<?php echo $in_post; ?>" class="<?php echo $before_after_post_menu_active; ?>">
```

### 🟠 XSS — `src/core/src/Admin/SettingsPage/OptinCampaigns.php:115` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/core/src/Admin/SettingsPage/OptinCampaigns.php
+++ b/src/core/src/Admin/SettingsPage/OptinCampaigns.php
@@ -115 +115 @@
+                            // FIX: esc_html( $sidebar_url )   /* or esc_attr / wp_kses_post depending on context */
                             <a href="<?php echo $sidebar_url; ?>" class="<?php echo $sidebar_menu_active; ?>">
```

### 🟠 XSS — `src/core/src/Admin/SettingsPage/OptinCampaigns.php:119` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/core/src/Admin/SettingsPage/OptinCampaigns.php
+++ b/src/core/src/Admin/SettingsPage/OptinCampaigns.php
@@ -119 +119 @@
+                            // FIX: esc_html( $notification_bar )   /* or esc_attr / wp_kses_post depending on context */
                             <a href="<?php echo $notification_bar; ?>" class="<?php echo $notification_bar_menu_active; ?>">
```

### 🟠 XSS — `src/core/src/Admin/SettingsPage/OptinCampaigns.php:124` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/core/src/Admin/SettingsPage/OptinCampaigns.php
+++ b/src/core/src/Admin/SettingsPage/OptinCampaigns.php
@@ -124 +124 @@
+                            // FIX: esc_html( $slide_in )   /* or esc_attr / wp_kses_post depending on context */
                             <a href="<?php echo $slide_in; ?>" class="<?php echo $slide_in_menu_active; ?>">
```

### 🟠 XSS — `src/core/src/EmailCampaigns/AbstractTemplate.php:415` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/core/src/EmailCampaigns/AbstractTemplate.php
+++ b/src/core/src/EmailCampaigns/AbstractTemplate.php
@@ -415 +415 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         <?php echo do_shortcode($this->get_body()); ?>
```

### 🟢 XSS — `src/connections/WooCommerceConnect/WooInit.php:291` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/connections/WooCommerceConnect/WooInit.php
+++ b/src/connections/WooCommerceConnect/WooInit.php
@@ -291 +291 @@
+// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 <option value="<?php echo $key ?>" <?php selected($key, $saved_lists) ?>><?php echo $value ?></option>
```

### 🟢 XSS — `src/connections/WooCommerceConnect/WooInit.php:302` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/connections/WooCommerceConnect/WooInit.php
+++ b/src/connections/WooCommerceConnect/WooInit.php
@@ -302 +302 @@
+// FIX: esc_html( $double_optin_settings['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <label for="<?php echo $double_optin_settings['id'] ?>"><?php echo $double_optin_settings['label'] ?></label>
```

### 🟢 XSS — `src/connections/WooCommerceConnect/WooInit.php:399` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/connections/WooCommerceConnect/WooInit.php
+++ b/src/connections/WooCommerceConnect/WooInit.php
@@ -399 +399 @@
+// FIX: esc_html( $checkout_key )   /* or esc_attr / wp_kses_post depending on context */
 <option value="<?php echo $checkout_key ?>" <?php selected($checkout_key, $saved_mapped_field) ?>><?php echo $checkout_value ?></option>
```

### 🟢 XSS — `src/core/src/Repositories/OptinThemesRepository.php:558` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $optin_type)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/core/src/Repositories/OptinThemesRepository.php
+++ b/src/core/src/Repositories/OptinThemesRepository.php
@@ -558 +558 @@
+// FIX: esc_html( $extra_class )   /* or esc_attr / wp_kses_post depending on context */
 <div id="mailoptin-optin-theme-list" class="mailoptin-optin-theme<?= $extra_class; ?> mailoptin-optin-theme-<?php echo $theme_class; ?>" data-optin-theme="<?php echo $theme_class; ?>" data-optin-type="<?php echo $optin_type; ?>">
```

### 🟢 XSS — `src/core/src/Repositories/OptinThemesRepository.php:568` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $optin_type)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/core/src/Repositories/OptinThemesRepository.php
+++ b/src/core/src/Repositories/OptinThemesRepository.php
@@ -568 +568 @@
+// FIX: esc_html( $url_target )   /* or esc_attr / wp_kses_post depending on context */
 <a <?= $url_target; ?> href="<?= $url; ?>" class="button button-primary mailoptin-theme-select" data-optin-theme="<?php echo $theme_class; ?>" data-optin-type="<?php echo $optin_type; ?>" title="<?php _e('Select this theme', 'mailoptin'); ?>">
```

### 🔵 RCE — `src/core/src/Functions/custom-settings-api.php:237` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/core/src/Functions/custom-settings-api.php
+++ b/src/core/src/Functions/custom-settings-api.php
@@ -237 +237 @@
+            // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitize_callable ) + allowlist
             call_user_func($sanitize_callable, $_POST[$this->option_name]),
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/core/src/Admin/SettingsPage/LicenseUpgrader.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mailoptin_connect_process`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler process() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          mailoptin
Version:         1.2.78.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      19  FalsePositives(x-verified): 0
Root Cause:      <a href="<?php echo MAILOPTIN_CONNECTIONS_SETTINGS_PAGE; ?>" class="<?php echo $
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
