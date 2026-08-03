# Vulnerability Scan Report — `the-post-grid` v7.9.3

- Generated: 2026-08-03 06:47:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d0fd94d903910a194fd8a4cda62ca3bcbadb80b04f05560934bbd542557417c2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 5 |

> Knowledge base has 6 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `app/Controllers/Admin/SetupWizardController.php:732` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/app/Controllers/Admin/SetupWizardController.php
+++ b/app/Controllers/Admin/SetupWizardController.php
@@ -732 +732 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $saved = update_option( rtTPG()->options['settings'], $updated_settings );
```

### 🟢 PLUGIN_INSTALL — `app/Controllers/Admin/SetupWizardController.php:906` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [interprocedural (param $request)]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/app/Controllers/Admin/SetupWizardController.php
+++ b/app/Controllers/Admin/SetupWizardController.php
@@ -906 +906 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 $result = activate_plugin( $plugin_file );
```

### 🔵 OPTIONS_WRITE — `app/Controllers/AjaxController.php:169` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/Controllers/AjaxController.php
+++ b/app/Controllers/AjaxController.php
@@ -169 +169 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( rtTPG()->options['settings'], wp_unslash( $_REQUEST ) );
```

## Cross-verified false positives

### ⚫ SSRF — `app/Controllers/BlocksController.php:117` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/app/Controllers/BlocksController.php
+++ b/app/Controllers/BlocksController.php
@@ -117 +117 @@
+// FIX: wp_http_validate_url( $layoutRequest ) + host allowlist before the request
 $layoutRequest     = wp_remote_get( $BASE_URL, $post_args );
```

### ⚫ SSRF — `app/Controllers/ElementorController.php:167` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/app/Controllers/ElementorController.php
+++ b/app/Controllers/ElementorController.php
@@ -167 +167 @@
+// FIX: wp_http_validate_url( $layoutRequest ) + host allowlist before the request
 $layoutRequest     = wp_remote_get( $BASE_URL, $post_args );
```

### ⚫ SSRF — `app/Controllers/BlocksController.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Controllers/BlocksController.php
+++ b/app/Controllers/BlocksController.php
@@ -83 +83 @@
+// FIX: wp_http_validate_url( $layoutRequest ) + host allowlist before the request
 $layoutRequest     = wp_remote_get( $BASE_URL, $post_args );
```

### ⚫ SSRF — `app/Controllers/ElementorController.php:131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Controllers/ElementorController.php
+++ b/app/Controllers/ElementorController.php
@@ -131 +131 @@
+// FIX: wp_http_validate_url( $layoutRequest ) + host allowlist before the request
 $layoutRequest     = wp_remote_get( $BASE_URL, $post_args );
```

### ⚫ LFI — `app/Controllers/AjaxController.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Controllers/AjaxController.php
+++ b/app/Controllers/AjaxController.php
@@ -101 +101 @@
+			// FIX: use an allowlist; validate_file($term) and restrict to a known base dir
 			$term   = isset( $_REQUEST['include'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['include'] ) ) : null;
```

---

```
======================================
Round Summary

Target:          the-post-grid
Version:         7.9.3
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 5
Root Cause:      $saved = update_option( rtTPG()->options['settings'], $updated_settings );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
