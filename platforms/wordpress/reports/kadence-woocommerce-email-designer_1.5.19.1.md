# Vulnerability Scan Report — `kadence-woocommerce-email-designer` v1.5.19.1

- Generated: 2026-07-30 01:40:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8baafd5ef46d75ceaed37b428eea81354bb31b3c28ccb8772ef1ee3a5fb83d2b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔵 inconclusive_authgated | 3 |

> Knowledge base has 4 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/class-kadence-woomail-customizer.php:1058` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-kadence-woomail-customizer.php
+++ b/includes/class-kadence-woomail-customizer.php
@@ -1058 +1058 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo $content;
```

### 🔵 FILE_UPLOAD — `includes/class-kadence-woomail-import-export.php:208` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-kadence-woomail-import-export.php
+++ b/includes/class-kadence-woomail-import-export.php
@@ -208 +208 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$file                    = wp_handle_upload( $_FILES['kadence-woomail-import-file'], $overrides );
```

### 🔵 LFI — `includes/class-kadence-woomail-import-export.php:220` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-kadence-woomail-import-export.php
+++ b/includes/class-kadence-woomail-import-export.php
@@ -220 +220 @@
+			// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 			$raw  = file_get_contents( $file['file'] );
```

### 🔵 PATH_TRAVERSAL — `includes/class-kadence-woomail-import-export.php:230` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches unlink, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-kadence-woomail-import-export.php
+++ b/includes/class-kadence-woomail-import-export.php
@@ -230 +230 @@
+			// FIX: sanitize_file_name( basename( $file['file'] ) ) + base-dir containment check
 			unlink( $file['file'] );
```

---

```
======================================
Round Summary

Target:          kadence-woocommerce-email-designer
Version:         1.5.19.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      echo $content;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
