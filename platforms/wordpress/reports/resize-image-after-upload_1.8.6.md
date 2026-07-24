# Vulnerability Scan Report — `resize-image-after-upload` v1.8.6

- Generated: 2026-07-24 12:27:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `959189121740bbfdcdea9e9a7fe2e16388b577aee58d1c4f665fe2c43cc107d6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 4 |

## Findings (candidates / confirmed)

### 🔵 XSS — `resize-image-after-upload.php:276` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/resize-image-after-upload.php
+++ b/resize-image-after-upload.php
@@ -276 +276 @@
+						// FIX: esc_html( $resizing_enabled )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="no" label="no" <?php echo ($resizing_enabled == 'no') ? 'selected="selected"' : ''; ?>>NO - do not resize images</option>
```

### 🔵 XSS — `resize-image-after-upload.php:277` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/resize-image-after-upload.php
+++ b/resize-image-after-upload.php
@@ -277 +277 @@
+						// FIX: esc_html( $resizing_enabled )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="yes" label="yes" <?php echo ($resizing_enabled == 'yes') ? 'selected="selected"' : ''; ?>>YES - resize large images</option>
```

### 🔵 XSS — `resize-image-after-upload.php:326` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/resize-image-after-upload.php
+++ b/resize-image-after-upload.php
@@ -326 +326 @@
+						// FIX: esc_html( $force_jpeg_recompression )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="no" label="no" <?php echo ($force_jpeg_recompression == 'no') ? 'selected="selected"' : ''; ?>>NO - only re-compress resized jpeg images</option>
```

### 🔵 XSS — `resize-image-after-upload.php:327` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/resize-image-after-upload.php
+++ b/resize-image-after-upload.php
@@ -327 +327 @@
+						// FIX: esc_html( $force_jpeg_recompression )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="yes" label="yes" <?php echo ($force_jpeg_recompression == 'yes') ? 'selected="selected"' : ''; ?>>YES - re-compress all uploaded jpeg images</option>
```

---

```
======================================
Round Summary

Target:          resize-image-after-upload
Version:         1.8.6
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      <option value="no" label="no" <?php echo ($resizing_enabled == 'no') ? 'selected
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
