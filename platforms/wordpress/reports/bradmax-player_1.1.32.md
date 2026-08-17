# Vulnerability Scan Report — `bradmax-player` v1.1.32

- Generated: 2026-08-17 22:25:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `10091a33141104cb120be6e1ca8ee7b2be45c0a01107d8a044641f90e51f2a9d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟢 FILE_DELETE — `bradmax-player.php:115` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `filesystem_delete`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches filesystem_delete

**Suggested fix (diff):**

```diff
--- a/bradmax-player.php
+++ b/bradmax-player.php
@@ -115 +115 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 $wp_filesystem->delete($file_rec['file']);
```

### 🟢 FILE_DELETE — `bradmax-player.php:121` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `filesystem_delete`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches filesystem_delete

**Suggested fix (diff):**

```diff
--- a/bradmax-player.php
+++ b/bradmax-player.php
@@ -121 +121 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 $wp_filesystem->delete($file_rec['file']);
```

### 🔵 FILE_UPLOAD — `bradmax-player.php:102` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/bradmax-player.php
+++ b/bradmax-player.php
@@ -102 +102 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$file_rec = wp_handle_upload($_FILES[$file_field],
```

### 🔶 FILE_UPLOAD — `bradmax-player.php:95` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `TEST_TYPE=false`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: TEST_TYPE=false in upload_customized_player_js (reach=?) - core mime check disabled

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `bradmax-player.php:95` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in upload_customized_player_js (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          bradmax-player
Version:         1.1.32
Finding:         file_delete via filesystem_delete
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      $wp_filesystem->delete($file_rec['file']);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
