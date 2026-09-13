# Vulnerability Scan Report — `easy-share-solution` v2.0.3

- Generated: 2026-09-13 03:17:22Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `820b2c5bf78cba9eaee4e7490060b06d5eda5060369fe0fc8e5dc821d1c3dd37`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 2 |
| 🟢 likely_true_positive_dataflow | 15 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `inc/class-easy-share-admin.php:535` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/class-easy-share-admin.php
+++ b/inc/class-easy-share-admin.php
@@ -535 +535 @@
+// FIX: esc_html( $show_floating_panel )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="checkbox" name="easy_share_settings[show_floating_panel]" value="1" ' . checked($show_floating_panel, 1, false) . '>';
```

### 🟢 XSS — `inc/class-easy-share-admin.php:592` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/class-easy-share-admin.php
+++ b/inc/class-easy-share-admin.php
@@ -592 +592 @@
+// FIX: esc_html( $enabled )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="checkbox" name="easy_share_settings[enabled]" value="1" ' . checked($enabled, true, false) . ' />';
```

### 🟢 XSS — `inc/class-easy-share-admin.php:670` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/class-easy-share-admin.php
+++ b/inc/class-easy-share-admin.php
@@ -670 +670 @@
+// FIX: esc_html( $show_count )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="checkbox" name="easy_share_settings[show_count]" value="1" ' . checked($show_count, true, false) . ' />';
```

### 🟢 XSS — `inc/class-easy-share-admin.php:683` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/class-easy-share-admin.php
+++ b/inc/class-easy-share-admin.php
@@ -683 +683 @@
+// FIX: esc_html( $analytics_enabled )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="checkbox" name="easy_share_settings[analytics_enabled]" value="1" ' . checked($analytics_enabled, true, false) . ' />';
```

### 🟢 XSS — `inc/class-easy-share-admin.php:738` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/class-easy-share-admin.php
+++ b/inc/class-easy-share-admin.php
@@ -738 +738 @@
+// FIX: esc_html( $auto_hide )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="checkbox" name="easy_share_settings[floating_panel_auto_hide]" value="1" ' . checked($auto_hide, true, false) . ' />';
```

### 🟢 XSS — `inc/class-easy-share-admin.php:766` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/class-easy-share-admin.php
+++ b/inc/class-easy-share-admin.php
@@ -766 +766 @@
+// FIX: esc_html( $front_page )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="checkbox" name="easy_share_settings[floating_panel_front_page]" value="1" ' . checked($front_page, true, false) . ' />';
```

### 🟢 XSS — `inc/class-easy-share-admin.php:780` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/class-easy-share-admin.php
+++ b/inc/class-easy-share-admin.php
@@ -780 +780 @@
+// FIX: esc_html( $home_page )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="checkbox" name="easy_share_settings[floating_panel_home_page]" value="1" ' . checked($home_page, true, false) . ' />';
```

### 🟢 OPTIONS_WRITE — `inc/class-easy-share-admin.php:955` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/class-easy-share-admin.php
+++ b/inc/class-easy-share-admin.php
@@ -955 +955 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $updated = update_option('easy_share_settings', $current_settings);
```

### 🟢 OPTIONS_WRITE — `inc/class-easy-share-core-api.php:1125` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/class-easy-share-core-api.php
+++ b/inc/class-easy-share-core-api.php
@@ -1125 +1125 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $result = update_option('easy_share_settings', $final_settings);
```

### 🟢 OPTIONS_WRITE — `inc/class-easy-share-settings.php:144` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $new_settings)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/class-easy-share-settings.php
+++ b/inc/class-easy-share-settings.php
@@ -144 +144 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option(self::OPTION_NAME, $updated_settings);
```

### 🟢 OPTIONS_WRITE — `inc/settings/class-analytics-settings.php:580` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $new_settings)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/settings/class-analytics-settings.php
+++ b/inc/settings/class-analytics-settings.php
@@ -580 +580 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option(self::OPTION_NAME, $updated_settings);
```

### 🟢 OPTIONS_WRITE — `inc/settings/class-design-settings.php:371` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $new_settings)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/settings/class-design-settings.php
+++ b/inc/settings/class-design-settings.php
@@ -371 +371 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option(self::OPTION_NAME, $updated_settings);
```

### 🟢 OPTIONS_WRITE — `inc/settings/class-general-settings.php:245` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $new_settings)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/settings/class-general-settings.php
+++ b/inc/settings/class-general-settings.php
@@ -245 +245 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option(self::OPTION_NAME, $updated_settings);
```

### 🟢 OPTIONS_WRITE — `inc/settings/class-icon-presets-settings.php:445` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $new_settings)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/settings/class-icon-presets-settings.php
+++ b/inc/settings/class-icon-presets-settings.php
@@ -445 +445 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option(self::OPTION_NAME, $updated_settings);
```

### 🟢 OPTIONS_WRITE — `inc/settings/class-platform-settings.php:272` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $new_settings)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/settings/class-platform-settings.php
+++ b/inc/settings/class-platform-settings.php
@@ -272 +272 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option(self::OPTION_NAME, $updated_settings);
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-easy-share-frontend.php:49` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:easy_share_track`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler track_share() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['easy_share_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-easy-share-frontend.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easy_share_track`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax track_share() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/class-easy-share-frontend.php:1438` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler track_share is [PUBLIC | HIGH] with guard=easy_share_nonce and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          easy-share-solution
Version:         2.0.3
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      18  FalsePositives(x-verified): 0
Root Cause:      echo '<input type="checkbox" name="easy_share_settings[show_floating_panel]" val
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
