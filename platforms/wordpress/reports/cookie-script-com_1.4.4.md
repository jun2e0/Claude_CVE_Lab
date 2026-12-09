# Vulnerability Scan Report — `cookie-script-com` v1.4.4

- Generated: 2026-12-09 16:29:46Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ac29e810bd52a72f521107673988020faaca8027f19d541158932bf031d919a8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 5 |
| ⚫ likely_false_positive | 8 |

> Knowledge base has 12 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `cookie-script-with-plan.php:347` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/cookie-script-with-plan.php
+++ b/cookie-script-with-plan.php
@@ -347 +347 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('cookie_script_item_src', $cookie_script_item_src, true);
```

### 🟢 OPTIONS_WRITE — `cookie-script-with-plan.php:351` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/cookie-script-with-plan.php
+++ b/cookie-script-with-plan.php
@@ -351 +351 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('cookie_script_google_consent_mode_enabled', $enable_google_consent_mode, true);
```

### 🟢 OPTIONS_WRITE — `cookie-script-without-plan.php:374` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/cookie-script-without-plan.php
+++ b/cookie-script-without-plan.php
@@ -374 +374 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('cookie_script_without_plan_privacy_policy_url', $cookieScriptPolicyUrl, true);
```

### 🟢 OPTIONS_WRITE — `cookie-script-without-plan.php:378` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/cookie-script-without-plan.php
+++ b/cookie-script-without-plan.php
@@ -378 +378 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('cookie_script_without_banner_language', $cookieScriptSelectedLanguage, true);
```

### 🟢 OPTIONS_WRITE — `cookie-script-without-plan.php:675` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/cookie-script-without-plan.php
+++ b/cookie-script-without-plan.php
@@ -675 +675 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('cookie_script_google_consent_mode_enabled', $enable_google_consent_mode, true);
```

### 🔶 XSS — `cookie-script-without-plan.php:537` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=cookie_script_google_consent_mode_settings)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `cookie-script-without-plan.php:402` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cookie-script-without-plan.php
+++ b/cookie-script-without-plan.php
@@ -402 +402 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response     = wp_remote_post('https://cookie-script.com/api/wp-scan/start', $args);
```

### ⚫ XSS — `utility/utility.php:96` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/utility/utility.php
+++ b/utility/utility.php
@@ -96 +96 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo get_option("cookie_script_location") === "wp_head" ? "checked" : ""; ?>>
```

### ⚫ XSS — `utility/utility.php:105` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/utility/utility.php
+++ b/utility/utility.php
@@ -105 +105 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo get_option("cookie_script_location") === "wp_footer" ? "checked" : ""; ?>>
```

### ⚫ XSS — `utility/utility.php:121` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/utility/utility.php
+++ b/utility/utility.php
@@ -121 +121 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo get_option("cookie_script_location_in_element") === "1" ? "checked" : ""; ?>>
```

### ⚫ XSS — `utility/utility.php:130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/utility/utility.php
+++ b/utility/utility.php
@@ -130 +130 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo get_option("cookie_script_location_in_element") === "1000" ? "checked" : ""; ?>>
```

### ⚫ XSS — `utility/utility.php:523` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/utility/utility.php
+++ b/utility/utility.php
@@ -523 +523 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 id="enable_google_consent_mode" <?php echo get_option("cookie_script_google_consent_mode_enabled") ? "checked" : "" ?>>
```

### ⚫ XSS — `utility/utility.php:536` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/utility/utility.php
+++ b/utility/utility.php
@@ -536 +536 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <div id="cs-settings" <?php if (!get_option("cookie_script_google_consent_mode_enabled")) echo 'style="display:none"'; ?>>
```

### ⚫ SSRF — `cookie-script-without-plan.php:284` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). axis ssrf: STORED(2nd-order) reaches an unvalidated wp_remote_* (no validation) from STORED(2nd-order) in cookie_script_initiate_scan, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          cookie-script-com
Version:         1.4.4
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 8
Root Cause:      update_option('cookie_script_item_src', $cookie_script_item_src, true);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
