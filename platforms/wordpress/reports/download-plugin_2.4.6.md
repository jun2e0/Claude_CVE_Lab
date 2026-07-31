# Vulnerability Scan Report — `download-plugin` v2.4.6

- Generated: 2026-07-31 02:12:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dd8615d9a16b3e38835e23cee24689695e6cd97eaf1fd1728b9377d8d113b28d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ LFI — `app/Plugins/Base.php:318` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Plugins/Base.php
+++ b/app/Plugins/Base.php
@@ -318 +318 @@
+// FIX: use an allowlist; validate_file($zip_file) and restrict to a known base dir
 readfile($zip_file);
```

### ⚫ LFI — `app/Themes/Base.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Themes/Base.php
+++ b/app/Themes/Base.php
@@ -69 +69 @@
+// FIX: use an allowlist; validate_file($zip_file) and restrict to a known base dir
 readfile( $zip_file );
```

### ⚫ FILE_UPLOAD — `app/Plugins/Dpwapuploader.php:312` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/Plugins/Dpwapuploader.php
+++ b/app/Plugins/Dpwapuploader.php
@@ -312 +312 @@
+                    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                     if( @move_uploaded_file( $tmpFilePath, $newFilePath ) ) {
```

---

```
======================================
Round Summary

Target:          download-plugin
Version:         2.4.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
