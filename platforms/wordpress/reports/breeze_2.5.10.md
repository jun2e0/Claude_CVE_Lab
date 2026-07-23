# Vulnerability Scan Report — `breeze` v2.5.10

- Generated: 2026-07-23 02:23:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c00bd2c85e552bed4dd6c031284b9f22c660f1f9a80045ca0c9d2479668b3cff`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `inc/cache/execute-cache.php:1115` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/inc/cache/execute-cache.php
+++ b/inc/cache/execute-cache.php
@@ -1115 +1115 @@
+			// FIX: strip CR/LF and sanitize before header( $hash )
 			header('ETag: "currency-' . $hash . '"');
```

### 🟢 LFI — `inc/breeze-admin.php:1201` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $tab)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/inc/breeze-admin.php
+++ b/inc/breeze-admin.php
@@ -1201 +1201 @@
+// FIX: use an allowlist; validate_file($tab) and restrict to a known base dir
 require_once BREEZE_PLUGIN_DIR . 'views/option-tabs/' . $tab . '-tab.php';
```

### 🟢 LFI — `inc/cache/config-cache.php:245` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/inc/cache/config-cache.php
+++ b/inc/cache/config-cache.php
@@ -245 +245 @@
+// FIX: use an allowlist; validate_file($breeze_temp_config) and restrict to a known base dir
 "\n\$breeze_temp_config = include \$config['config_path'];" .
```

### 🔵 LFI — `inc/wp-cli/class-breeze-settings-import-export.php:49` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/wp-cli/class-breeze-settings-import-export.php
+++ b/inc/wp-cli/class-breeze-settings-import-export.php
@@ -49 +49 @@
+			// FIX: use an allowlist; validate_file($get_file_content) and restrict to a known base dir
 			$get_file_content = file_get_contents( $_FILES['breeze_import_file']['tmp_name'] );
```

## Cross-verified false positives

### ⚫ SSRF — `inc/breeze-configuration.php:1801` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/breeze-configuration.php
+++ b/inc/breeze-configuration.php
@@ -1801 +1801 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_get( 'https://sitecheck.sucuri.net/api/v3/?scan=' . $cdn_url, $args );
```

---

```
======================================
Round Summary

Target:          breeze
Version:         2.5.10
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      header('ETag: "currency-' . $hash . '"');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
