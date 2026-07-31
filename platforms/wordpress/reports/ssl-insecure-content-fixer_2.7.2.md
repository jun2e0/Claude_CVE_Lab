# Vulnerability Scan Report — `ssl-insecure-content-fixer` v2.7.2

- Generated: 2026-07-31 05:54:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5ccaedcc2950c05cbc9844e28885f71c2af89f78d979e17f297ff3f7c4a3bb6e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔵 inconclusive_authgated | 1 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `nowp/ajax.php:236` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/nowp/ajax.php
+++ b/nowp/ajax.php
@@ -236 +236 @@
+		// FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_ORIGIN'] )
 		@header('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']);
```

### 🟠 HEADER_INJECTION — `nowp/ajax.php:253` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/nowp/ajax.php
+++ b/nowp/ajax.php
@@ -253 +253 @@
+		// FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_ORIGIN'] )
 		@header('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']);
```

### 🔵 OPTIONS_WRITE — `includes/class.SSLInsecureContentFixerAdmin.php:202` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class.SSLInsecureContentFixerAdmin.php
+++ b/includes/class.SSLInsecureContentFixerAdmin.php
@@ -202 +202 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_site_option(SSLFIX_PLUGIN_OPTIONS, $options);
```

---

```
======================================
Round Summary

Target:          ssl-insecure-content-fixer
Version:         2.7.2
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      @header('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
