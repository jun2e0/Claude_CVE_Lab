# Vulnerability Scan Report — `mango-buttons` v1.2.9

- Generated: 2026-08-18 10:53:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `903b9b2660344ec1601ea6785cc11b1aa0ad02c75ca465ee24362d8fc4d80cd8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `admin/controllers/settings.php:35` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $settings)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/controllers/settings.php
+++ b/admin/controllers/settings.php
@@ -35 +35 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('mb_email', $settings['email']);
```

### 🟢 OPTIONS_WRITE — `admin/controllers/settings.php:41` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $settings)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/controllers/settings.php
+++ b/admin/controllers/settings.php
@@ -41 +41 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('mb_icon_color', $settings['icon_color']);
```

### 🔵 XSS — `admin/ajax/mb-ajax-handler.php:39` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 3 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/ajax/mb-ajax-handler.php
+++ b/admin/ajax/mb-ajax-handler.php
@@ -39 +39 @@
+				// FIX: esc_html( $_REQUEST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo mb_settings::save_settings($_REQUEST['settings'], 'json');
```

### 🔵 XSS — `admin/ajax/mb-ajax-handler.php:45` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 3 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/ajax/mb-ajax-handler.php
+++ b/admin/ajax/mb-ajax-handler.php
@@ -45 +45 @@
+				// FIX: esc_html( $_REQUEST['email'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo mb_setup::complete_setup($_REQUEST['email'], $_REQUEST['subscribed'], 'json');
```

---

```
======================================
Round Summary

Target:          mango-buttons
Version:         1.2.9
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      update_option('mb_email', $settings['email']);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
