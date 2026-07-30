# Vulnerability Scan Report — `wp-seopress` v10.1

- Generated: 2026-07-30 05:17:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `369d766492d8070babad4df81f0075871925520378549f4c9f72cbbd4bc76fef`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 SSRF — `inc/admin/wizard/admin-wizard.php:976` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/wizard/admin-wizard.php
+++ b/inc/admin/wizard/admin-wizard.php
@@ -976 +976 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post(
```

### 🟡 SSRF — `inc/admin/wizard/admin-wizard.php:993` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/wizard/admin-wizard.php
+++ b/inc/admin/wizard/admin-wizard.php
@@ -993 +993 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post(
```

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

### ⚪ RCE — `src/Actions/Admin/ModuleMetabox.php:321` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Actions/Admin/ModuleMetabox.php
+++ b/src/Actions/Admin/ModuleMetabox.php
@@ -321 +321 @@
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
Version:         10.1
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
