# Vulnerability Scan Report — `adaptive-images` v0.6.73

- Generated: 2026-08-04 06:43:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c6c2e75536929e28ff3c071330aaa221a522dad916478a0c2f4f4a7c6d4e8ac6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🔵 inconclusive_authgated | 4 |

## Findings (candidates / confirmed)

### 🔵 XSS — `adaptive-images-admin.php:811` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/adaptive-images-admin.php
+++ b/adaptive-images-admin.php
@@ -811 +811 @@
-         if ( $_GET['action'] == 'print-debug-info' && 
+         // FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
+         if ( $_GET['action'] == 'print-debug-info' &&
```

### 🔵 XSS — `adaptive-images-admin.php:812` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/adaptive-images-admin.php
+++ b/adaptive-images-admin.php
@@ -812 +812 @@
+              // FIX: esc_html( $_GET['_wpnonce'] )   /* or esc_attr / wp_kses_post depending on context */
               wp_verify_nonce( $_GET['_wpnonce'], 'adaptive-images-print-debug-info' ) ) {
```

### 🔵 XSS — `adaptive-images-admin.php:828` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/adaptive-images-admin.php
+++ b/adaptive-images-admin.php
@@ -828 +828 @@
-         if ( $_GET['action'] == 'print-diagnostic-info' && 
+         // FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
+         if ( $_GET['action'] == 'print-diagnostic-info' &&
```

### 🔵 XSS — `adaptive-images-admin.php:829` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/adaptive-images-admin.php
+++ b/adaptive-images-admin.php
@@ -829 +829 @@
+              // FIX: esc_html( $_GET['_wpnonce'] )   /* or esc_attr / wp_kses_post depending on context */
               wp_verify_nonce( $_GET['_wpnonce'], 'adaptive-images-print-diagnostic-info' ) ) {
```

### 🔶 FILE_UPLOAD — `adaptive-images-upgrade.php:120` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in adaptive_images_upgrade_action_upgraded_from_v0208 (reach=ADMIN) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          adaptive-images
Version:         0.6.73
Finding:         xss via print
Status:          inconclusive_authgated
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      if ( $_GET['action'] == 'print-debug-info' &&
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
