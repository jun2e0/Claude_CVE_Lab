# Vulnerability Scan Report — `template-kit-import` v1.0.16

- Generated: 2026-07-23 02:22:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f3b15efcb2e9ed9d1730c4e111b9bfc27626ce1a53ca1a9dbda82960b2984827`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 RCE — `inc/backend/class-rest.php:78` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/inc/backend/class-rest.php
+++ b/inc/backend/class-rest.php
@@ -78 +78 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $routes[ $rest_key ] ) + allowlist
 if ( call_user_func( $routes[ $rest_key ][0]['permission_callback'], $request ) ) {
```

## Cross-verified false positives

### ⚫ SSRF — `inc/api/class-template-kit-import.php:294` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/inc/api/class-template-kit-import.php
+++ b/inc/api/class-template-kit-import.php
@@ -294 +294 @@
+				// FIX: wp_http_validate_url( $placeholder_url ) + host allowlist before the request
 				wp_remote_head( $placeholder_url . '?kit=' . urlencode( $kit_name ) . '&image=' . urlencode( $image_url ) );
```

### ⚫ SSRF — `inc/api/class-template-kit-import.php:309` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/inc/api/class-template-kit-import.php
+++ b/inc/api/class-template-kit-import.php
@@ -309 +309 @@
+				// FIX: wp_http_validate_url( $error_url ) + host allowlist before the request
 				wp_remote_head( $error_url . '?kit=' . urlencode( $kit_name ) . '&image=' . urlencode( $image_url ) );
```

---

```
======================================
Round Summary

Target:          template-kit-import
Version:         1.0.16
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      if ( call_user_func( $routes[ $rest_key ][0]['permission_callback'], $request ) 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
