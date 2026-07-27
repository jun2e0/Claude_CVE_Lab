# Vulnerability Scan Report — `tcd-classic-editor` v1.3.5

- Generated: 2026-07-27 04:34:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e094e7eb2b389830891710d7a2ca0f6b6e9efa8a65c26d3d8044c9feece492fe`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 3 |

## Findings (candidates / confirmed)

### 🟢 XSS — `classes/class-tcdce-toc.php:383` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/class-tcdce-toc.php
+++ b/classes/class-tcdce-toc.php
@@ -383 +383 @@
+// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="checkbox" name="hide_toc" value="1"' . checked( 1, get_post_meta( $post->ID, 'hide_toc', true ), false ) . '/>';
```

### 🔵 XSS — `classes/support/class-tcdce-support.php:490` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/support/class-tcdce-support.php
+++ b/classes/support/class-tcdce-support.php
@@ -490 +490 @@
+						// FIX: esc_html( $editor )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="radio" name="classic-editor-replace" id="classic-editor-classic" value="classic"<?php if ( $editor !== 'block' ) echo ' checked'; ?> />
```

### 🔵 XSS — `classes/support/class-tcdce-support.php:494` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/support/class-tcdce-support.php
+++ b/classes/support/class-tcdce-support.php
@@ -494 +494 @@
+						// FIX: esc_html( $editor )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="radio" name="classic-editor-replace" id="classic-editor-block" value="block"<?php if ( $editor === 'block' ) echo ' checked'; ?> />
```

### 🔵 LFI — `helper.php:195` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/helper.php
+++ b/helper.php
@@ -195 +195 @@
+  // FIX: use an allowlist; validate_file($json_string) and restrict to a known base dir
   $json_string = file_get_contents( $uploaded_file_path );
```

---

```
======================================
Round Summary

Target:          tcd-classic-editor
Version:         1.3.5
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      echo '<input type="checkbox" name="hide_toc" value="1"' . checked( 1, get_post_m
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
