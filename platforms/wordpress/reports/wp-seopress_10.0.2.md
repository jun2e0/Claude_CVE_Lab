# Vulnerability Scan Report — `wp-seopress` v10.0.2

- Generated: 2026-07-24 17:20:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e5ad4bbcf933ad0e52272a02eda82a7b7bb8506840148f7af6faa87eebc872e9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 LFI — `inc/functions/options-import-export.php:65` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/functions/options-import-export.php
+++ b/inc/functions/options-import-export.php
@@ -65 +65 @@
+	// FIX: use an allowlist; validate_file($file_contents) and restrict to a known base dir
 	$file_contents = file_get_contents( $import_file );
```

### ⚪ RCE — `src/Actions/Admin/ModuleMetabox.php:294` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Actions/Admin/ModuleMetabox.php
+++ b/src/Actions/Admin/ModuleMetabox.php
@@ -294 +294 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $spec ) + allowlist
 			return call_user_func( $spec, $raw );
```

## Cross-verified false positives

### ⚫ LFI — `src/Actions/Ajax/MetaboxRestProxy.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Actions/Ajax/MetaboxRestProxy.php
+++ b/src/Actions/Ajax/MetaboxRestProxy.php
@@ -83 +83 @@
+			// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 			$body = file_get_contents( 'php://input' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

---

```
======================================
Round Summary

Target:          wp-seopress
Version:         10.0.2
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $file_contents = file_get_contents( $import_file );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
