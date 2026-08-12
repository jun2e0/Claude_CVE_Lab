# Vulnerability Scan Report — `ezoic-integration` v2.24.0

- Generated: 2026-08-12 05:26:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8c5af36c6d158ce29123ee8d89277f24412abe2f6572a2d6ede6858a88a362a1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `includes/adtester/class-ezoic-adtester.php:1166` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/adtester/class-ezoic-adtester.php
+++ b/includes/adtester/class-ezoic-adtester.php
@@ -1166 +1166 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			\update_option( 'ez_ad_integration_enabled', $value );
```

### 🟠 LFI — `includes/class-ezoic-integration-file-content-collector.php:50` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-ezoic-integration-file-content-collector.php
+++ b/includes/class-ezoic-integration-file-content-collector.php
@@ -50 +50 @@
+		// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 		$content = file_get_contents( $cached_file, true );
```

### 🟠 OPTIONS_WRITE — `includes/content/cms/class-ezoic-cms.php:122` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/content/cms/class-ezoic-cms.php
+++ b/includes/content/cms/class-ezoic-cms.php
@@ -122 +122 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				\update_option( 'ez_cms_enabled', $value );
```

### 🟠 OPTIONS_WRITE — `includes/content/emote/class-ezoic-emote-export.php:146` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/content/emote/class-ezoic-emote-export.php
+++ b/includes/content/emote/class-ezoic-emote-export.php
@@ -146 +146 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		\update_option( 'ez_emote_enabled', $is_enabled );
```

### 🟠 OPTIONS_WRITE — `includes/content/emote/class-ezoic-emote-export.php:171` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/content/emote/class-ezoic-emote-export.php
+++ b/includes/content/emote/class-ezoic-emote-export.php
@@ -171 +171 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		\update_option( 'ez_emote', $is_enabled );
```

### 🟠 OPTIONS_WRITE — `includes/content/emote/class-ezoic-emote.php:74` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/content/emote/class-ezoic-emote.php
+++ b/includes/content/emote/class-ezoic-emote.php
@@ -74 +74 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				\update_option( 'ez_emote_enabled', $value );
```

### 🟢 XSS — `public/class-ezoic-debug-data.php:47` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/public/class-ezoic-debug-data.php
+++ b/public/class-ezoic-debug-data.php
@@ -47 +47 @@
+// FIX: esc_html( $debug_content )   /* or esc_attr / wp_kses_post depending on context */
 return "<!-- " . print_r($debug_content, true) . "-->";
```

### 🔶 FILE_UPLOAD — `includes/class-ezoic-integration-cache-identifier.php:322` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in modify_advanced_cache (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/class-ezoic-integration-cache-endpoints.php:213` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-ezoic-integration-cache-endpoints.php
+++ b/includes/class-ezoic-integration-cache-endpoints.php
@@ -213 +213 @@
+				// FIX: use an allowlist; validate_file($post_input) and restrict to a known base dir
 				$post_input = file_get_contents('php://input');
```

### ⚫ SSRF — `includes/class-ezoic-integration-cache-endpoints.php:256` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-ezoic-integration-cache-endpoints.php
+++ b/includes/class-ezoic-integration-cache-endpoints.php
@@ -256 +256 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request($url, $args);
```

### ⚫ SSRF — `includes/class-ezoic-integration-request-utils.php:78` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $settings)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-ezoic-integration-request-utils.php
+++ b/includes/class-ezoic-integration-request-utils.php
@@ -78 +78 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request($settings[CURLOPT_URL], $args);
```

---

```
======================================
Round Summary

Target:          ezoic-integration
Version:         2.24.0
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 3
Root Cause:      \update_option( 'ez_ad_integration_enabled', $value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
