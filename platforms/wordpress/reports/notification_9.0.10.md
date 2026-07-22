# Vulnerability Scan Report — `notification` v9.0.10

- Generated: 2026-07-22 10:06:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ee765356095d6fbba5e16b0ab6a91d6a5a9449b215ffbd399cd93d36565ed67e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🟢 RCE — `src/Admin/ImportExport.php:210` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/src/Admin/ImportExport.php
+++ b/src/Admin/ImportExport.php
@@ -210 +210 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $processMethod ) + allowlist
 ? call_user_func($processMethod, $data)
```

### 🔵 RCE — `src/Admin/ImportExport.php:81` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/ImportExport.php
+++ b/src/Admin/ImportExport.php
@@ -81 +81 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $exportMethod ) + allowlist
 				? call_user_func($exportMethod, explode(',', sanitize_text_field(wp_unslash($_GET['items'] ?? ''))))
```

### 🔵 LFI — `src/Admin/ImportExport.php:193` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/ImportExport.php
+++ b/src/Admin/ImportExport.php
@@ -193 +193 @@
+		// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 		$json = file_get_contents($file['tmp_name']);
```

---

```
======================================
Round Summary

Target:          notification
Version:         9.0.10
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      ? call_user_func($processMethod, $data)
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
