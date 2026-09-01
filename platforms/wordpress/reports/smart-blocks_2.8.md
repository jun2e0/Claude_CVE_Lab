# Vulnerability Scan Report — `smart-blocks` v2.8

- Generated: 2026-09-01 22:54:30Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `46ab05bcede27fdf19e2c735e66c097ced15f3c058c399500f646065f0834a04`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ SSRF — `inc/template-library.php:84` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_remote, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/template-library.php
+++ b/inc/template-library.php
@@ -84 +84 @@
+			// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 			$request = wp_remote_get($url);
```

### ⚫ OPTIONS_WRITE — `smart-blocks.php:111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/smart-blocks.php
+++ b/smart-blocks.php
@@ -111 +111 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             $update_blocks = update_option('sb_blocks', $data_ar);
```

### ⚫ FILE_UPLOAD — `inc/template-library.php:148` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `download_url`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/template-library.php
+++ b/inc/template-library.php
@@ -148 +148 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$tmp = download_url($url);
```

---

```
======================================
Round Summary

Target:          smart-blocks
Version:         2.8
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
