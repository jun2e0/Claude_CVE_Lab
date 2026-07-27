# Vulnerability Scan Report — `pos-entegrator` v3.8.1

- Generated: 2026-07-27 06:43:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `45802cddb9056ba04a0bfb69ec95868c599039dd2bb463fdd653c132cfc64998`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 RCE — `includes/gpos-functions.php:357` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $transaction)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/gpos-functions.php
+++ b/includes/gpos-functions.php
@@ -357 +357 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $plugin_payment_gateway ) + allowlist
 $plugin_payment_gateway              = call_user_func( $function );
```

### 🔵 RCE — `hooks/class-gpos-ajax.php:189` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/hooks/class-gpos-ajax.php
+++ b/hooks/class-gpos-ajax.php
@@ -189 +189 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $response ) + allowlist
 				$response = call_user_func( $action, $request );
```

## Cross-verified false positives

### ⚫ LFI — `hooks/class-gpos-ajax.php:168` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/hooks/class-gpos-ajax.php
+++ b/hooks/class-gpos-ajax.php
@@ -168 +168 @@
+			// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 			$request     = json_decode( file_get_contents( 'php://input' ) );
```

---

```
======================================
Round Summary

Target:          pos-entegrator
Version:         3.8.1
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $plugin_payment_gateway              = call_user_func( $function );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
