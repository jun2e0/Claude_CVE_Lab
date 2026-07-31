# Vulnerability Scan Report — `login-recaptcha` v1.8.1

- Generated: 2026-07-31 13:51:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d01342b4cc5bc2a112ddba3a97b6886c097044e54c2256c4924d2db7812c6f81`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `login-nocaptcha.php:282` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/login-nocaptcha.php
+++ b/login-nocaptcha.php
@@ -282 +282 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('login_nocaptcha_error', sprintf(__('Login NoCaptcha was bypassed on login page: %s.','login-recaptcha'), esc_html(basename($_SERVER['PHP_SELF']))));
```

### 🟢 OPTIONS_WRITE — `login-nocaptcha.php:298` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/login-nocaptcha.php
+++ b/login-nocaptcha.php
@@ -298 +298 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('login_nocaptcha_error', sprintf(__('Login NoCaptcha could not reach Google to verify the reCAPTCHA. Please check your server SSL configuration. The error was: %s.','login-recaptcha'), esc_html($error_msg)));
```

## Cross-verified false positives

### ⚫ SSRF — `login-nocaptcha.php:293` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/login-nocaptcha.php
+++ b/login-nocaptcha.php
@@ -293 +293 @@
+// FIX: wp_http_validate_url( $result ) + host allowlist before the request
 $result = wp_remote_post('https://www.google.com/recaptcha/api/siteverify', array('body' => $payload) );
```

---

```
======================================
Round Summary

Target:          login-recaptcha
Version:         1.8.1
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      update_option('login_nocaptcha_error', sprintf(__('Login NoCaptcha was bypassed 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
