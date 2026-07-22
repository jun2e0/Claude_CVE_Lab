# Vulnerability Scan Report — `autoptimize` v3.1.15.1

- Generated: 2026-07-22 12:51:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d16d7efbc1c86ea9f3c091e5eb8c0a6fed96403ec62ab7a86a39853c8e4b0946`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 OPEN_REDIRECT — `classes/autoptimizeCache.php:709` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/classes/autoptimizeCache.php
+++ b/classes/autoptimizeCache.php
@@ -709 +709 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $fallback_target, home_url() ) )
 wp_redirect( $fallback_target, 302 );
```

### 🔵 LFI — `classes/autoptimizeCriticalCSSSettingsAjax.php:52` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 3 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/autoptimizeCriticalCSSSettingsAjax.php
+++ b/classes/autoptimizeCriticalCSSSettingsAjax.php
@@ -52 +52 @@
+                // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
                 $content = file_get_contents( $critcssfile );
```

### 🔵 XSS — `classes/autoptimizeMetabox.php:211` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/autoptimizeMetabox.php
+++ b/classes/autoptimizeMetabox.php
@@ -211 +211 @@
+                        // FIX: esc_html( $_slug )   /* or esc_attr / wp_kses_post depending on context */
                         'path'  : '<?php echo $_slug; ?>',
```

## Cross-verified false positives

### ⚫ PATH_TRAVERSAL — `classes/autoptimizeCriticalCSSSettingsAjax.php:95` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches file_put_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/autoptimizeCriticalCSSSettingsAjax.php
+++ b/classes/autoptimizeCriticalCSSSettingsAjax.php
@@ -95 +95 @@
+                // FIX: sanitize_file_name( basename( $status ) ) + base-dir containment check
                 $status      = file_put_contents( $critcssfile, $critcsscontents, LOCK_EX );
```

### ⚫ PATH_TRAVERSAL — `classes/autoptimizeCriticalCSSSettingsAjax.php:151` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches unlink, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/autoptimizeCriticalCSSSettingsAjax.php
+++ b/classes/autoptimizeCriticalCSSSettingsAjax.php
@@ -151 +151 @@
+                // FIX: sanitize_file_name( basename( $status ) ) + base-dir containment check
                 $status = unlink( $critcssfile );
```

### ⚫ FILE_UPLOAD — `classes/autoptimizeCriticalCSSSettingsAjax.php:368` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/autoptimizeCriticalCSSSettingsAjax.php
+++ b/classes/autoptimizeCriticalCSSSettingsAjax.php
@@ -368 +368 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             move_uploaded_file( $_FILES['file']['tmp_name'], $zipfile );
```

---

```
======================================
Round Summary

Target:          autoptimize
Version:         3.1.15.1
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 3
Root Cause:      wp_redirect( $fallback_target, 302 );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
