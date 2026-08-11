# Vulnerability Scan Report — `opml-importer` v0.3.2

- Generated: 2026-08-11 04:11:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `78fc56ec6bb4b8864846ef1f63eda22644d3d5238bb266e6884c6a2f03f8b7d8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 4 |

## Findings (candidates / confirmed)

### 🔵 FILE_UPLOAD — `opml-importer.php:126` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** 3 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/opml-importer.php
+++ b/opml-importer.php
@@ -126 +126 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$file = wp_handle_upload($_FILES['userfile'], $overrides);
```

### 🔵 LFI — `opml-importer.php:141` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 3 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/opml-importer.php
+++ b/opml-importer.php
@@ -141 +141 @@
+				// FIX: use an allowlist; validate_file($opml) and restrict to a known base dir
 				$opml = file_get_contents($opml_url);
```

### 🔵 PATH_TRAVERSAL — `opml-importer.php:183` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches unlink, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/opml-importer.php
+++ b/opml-importer.php
@@ -183 +183 @@
+	// FIX: sanitize_file_name( basename( $opml_url ) ) + base-dir containment check
 	@unlink($opml_url);
```

### 🔵 FILE_DELETE — `opml-importer.php:183` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches unlink, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/opml-importer.php
+++ b/opml-importer.php
@@ -183 +183 @@
+	// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 	@unlink($opml_url);
```

---

```
======================================
Round Summary

Target:          opml-importer
Version:         0.3.2
Finding:         file_upload via wp_handle_upload
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $file = wp_handle_upload($_FILES['userfile'], $overrides);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
