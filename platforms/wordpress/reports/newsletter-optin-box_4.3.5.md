# Vulnerability Scan Report — `newsletter-optin-box` v4.3.5

- Generated: 2026-08-12 05:24:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b334ff9c4c50655c9172485ebebba7759e445af769de6883e0d9ac0715c1b2f2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 2 |

> Knowledge base has 4 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 RCE — `includes/class-noptin-dynamic-content-tags.php:273` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $config)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/class-noptin-dynamic-content-tags.php
+++ b/includes/class-noptin-dynamic-content-tags.php
@@ -273 +273 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $replacement ) + allowlist
 $replacement = call_user_func( $config['callback'], $attributes, $tag, $config );
```

### 🟢 XSS — `includes/functions.php:2411` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $log)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -2411 +2411 @@
+// FIX: esc_html( $log )   /* or esc_attr / wp_kses_post depending on context */
 $log = print_r( $log, true ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🔵 OPTIONS_WRITE — `includes/admin/class-noptin-admin.php:169` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-noptin-admin.php
+++ b/includes/admin/class-noptin-admin.php
@@ -169 +169 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'noptin_review_nag', (int) $_GET['noptin_review_nag'] );
```

### 🔵 OPTIONS_WRITE — `includes/admin/class-noptin-admin.php:176` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-noptin-admin.php
+++ b/includes/admin/class-noptin-admin.php
@@ -176 +176 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'noptin_black_friday_dismissed', (int) $_GET['noptin_black_friday_dismissed'] );
```

### ⚪ LFI — `includes/class-noptin-page.php:283` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-noptin-page.php
+++ b/includes/class-noptin-page.php
@@ -283 +283 @@
+		// FIX: use an allowlist; validate_file($template) and restrict to a known base dir
 		include apply_filters( 'noptin_actions_page_template', $template, $action );
```

### ⚪ SSRF — `includes/functions.php:438` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -438 +438 @@
+	// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 	$response = wp_remote_get( $url );
```

---

```
======================================
Round Summary

Target:          newsletter-optin-box
Version:         4.3.5
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      $replacement = call_user_func( $config['callback'], $attributes, $tag, $config )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
