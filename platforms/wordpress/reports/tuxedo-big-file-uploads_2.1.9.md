# Vulnerability Scan Report — `tuxedo-big-file-uploads` v2.1.9

- Generated: 2026-07-26 12:49:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `39b6a178c85ccc573874b1d8b7839c6b6c8abb737a44e91ed4dc5520940b36cb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🔵 XSS — `tuxedo_big_file_uploads.php:643` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** auth, capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 3 engines agree input reaches echo, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/tuxedo_big_file_uploads.php
+++ b/tuxedo_big_file_uploads.php
@@ -643 +643 @@
+                    // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
                     echo apply_filters( "async_upload_{$type}", $id );
```

## Cross-verified false positives

### ⚫ XSS — `tuxedo_big_file_uploads.php:939` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tuxedo_big_file_uploads.php
+++ b/tuxedo_big_file_uploads.php
@@ -939 +939 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(
```

### ⚫ XSS — `tuxedo_big_file_uploads.php:967` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tuxedo_big_file_uploads.php
+++ b/tuxedo_big_file_uploads.php
@@ -967 +967 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(
```

### ⚫ PATH_TRAVERSAL — `tuxedo_big_file_uploads.php:534` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/tuxedo_big_file_uploads.php
+++ b/tuxedo_big_file_uploads.php
@@ -534 +534 @@
+// FIX: sanitize_file_name( basename( $filePath ) ) + base-dir containment check
 @unlink( $filePath );
```

---

```
======================================
Round Summary

Target:          tuxedo-big-file-uploads
Version:         2.1.9
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      echo apply_filters( "async_upload_{$type}", $id );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
