# Vulnerability Scan Report — `travelfic-toolkit` v1.5.3

- Generated: 2026-08-10 04:18:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `39388db52d0d8a0c0513a6e386168ab69ead7e6e65ea356e44f99192e7a261e3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 6 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `inc/class/class-importer.php:240` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class/class-importer.php
+++ b/inc/class/class-importer.php
@@ -240 +240 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url );
```

### 🟡 SSRF — `inc/class/class-importer.php:413` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class/class-importer.php
+++ b/inc/class/class-importer.php
@@ -413 +413 @@
+// FIX: wp_http_validate_url( $palette_response ) + host allowlist before the request
 $palette_response = wp_remote_get( $palette_url );
```

### 🟡 SSRF — `inc/class/class-importer.php:448` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class/class-importer.php
+++ b/inc/class/class-importer.php
@@ -448 +448 @@
+// FIX: wp_http_validate_url( $theme_style_response ) + host allowlist before the request
 $theme_style_response = wp_remote_get( $theme_style_url );
```

### 🟡 LFI — `inc/class/class-importer.php:715` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class/class-importer.php
+++ b/inc/class/class-importer.php
@@ -715 +715 @@
+// FIX: use an allowlist; validate_file($page_image_data) and restrict to a known base dir
 $page_image_data = file_get_contents( $media );
```

### 🟡 LFI — `inc/class/class-importer.php:749` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class/class-importer.php
+++ b/inc/class/class-importer.php
@@ -749 +749 @@
+// FIX: use an allowlist; validate_file($page_image_data) and restrict to a known base dir
 $page_image_data = file_get_contents( $tft_header_bg );
```

### 🟡 DESERIALIZE — `inc/class/class-importer.php:1059` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class/class-importer.php
+++ b/inc/class/class-importer.php
@@ -1059 +1059 @@
+// FIX: json_decode($menu_items) OR unserialize($menu_items, ['allowed_classes' => false])
 $menu_items = unserialize($serialized_menu);
```

## Cross-verified false positives

### ⚫ SSRF — `inc/class/class-importer.php:500` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class/class-importer.php
+++ b/inc/class/class-importer.php
@@ -500 +500 @@
+// FIX: wp_http_validate_url( $settings_files ) + host allowlist before the request
 $settings_files = wp_remote_get( $demo_data_url );
```

### ⚫ SSRF — `inc/class/class-importer.php:526` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class/class-importer.php
+++ b/inc/class/class-importer.php
@@ -526 +526 @@
+// FIX: wp_http_validate_url( $customizers_files ) + host allowlist before the request
 $customizers_files = wp_remote_get( $demo_data_url );
```

### ⚫ SSRF — `inc/class/class-importer.php:646` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class/class-importer.php
+++ b/inc/class/class-importer.php
@@ -646 +646 @@
+// FIX: wp_http_validate_url( $forms_files ) + host allowlist before the request
 $forms_files = wp_remote_get( $demo_forms_data_url );
```

### ⚫ SSRF — `inc/class/class-importer.php:669` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class/class-importer.php
+++ b/inc/class/class-importer.php
@@ -669 +669 @@
+// FIX: wp_http_validate_url( $pages_files ) + host allowlist before the request
 $pages_files = wp_remote_get( $demo_data_url );
```

### ⚫ SSRF — `inc/class/class-importer.php:1056` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class/class-importer.php
+++ b/inc/class/class-importer.php
@@ -1056 +1056 @@
+// FIX: wp_http_validate_url( $serialized_menu ) + host allowlist before the request
 $serialized_menu = wp_remote_get( $demo_data_url );
```

### ⚫ SSRF — `inc/class/class-importer.php:1178` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class/class-importer.php
+++ b/inc/class/class-importer.php
@@ -1178 +1178 @@
+// FIX: wp_http_validate_url( $import_file ) + host allowlist before the request
 $import_file   = wp_remote_get( $demo_data_url );
```

---

```
======================================
Round Summary

Target:          travelfic-toolkit
Version:         1.5.3
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 6
Root Cause:      $response = wp_remote_get( $url );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
