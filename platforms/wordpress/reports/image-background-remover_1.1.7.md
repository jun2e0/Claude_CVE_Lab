# Vulnerability Scan Report — `image-background-remover` v1.1.7

- Generated: 2026-07-18 07:07:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3888ea65de4b3a27797447a617f6916733ee7ad95a486a21c9d6151f708ce3f6`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 6 |

## Findings (candidates / confirmed)

### 🟡 XSS — `image-background-remover.php:1449` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/image-background-remover.php
+++ b/image-background-remover.php
@@ -1449 +1449 @@
+// FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
 echo rmbg_render_pagination_html('top', $current_page, $total_pages, $images_per_page, $per_page_options, $active_filters);
```

### 🟡 XSS — `image-background-remover.php:1466` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/image-background-remover.php
+++ b/image-background-remover.php
@@ -1466 +1466 @@
+// FIX: esc_html( $image_id )   /* or esc_attr / wp_kses_post depending on context */
 echo rmbg_render_image_list_item((int) $image_id, $ctx);
```

### 🟡 XSS — `image-background-remover.php:1472` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/image-background-remover.php
+++ b/image-background-remover.php
@@ -1472 +1472 @@
+// FIX: esc_html( $image_id )   /* or esc_attr / wp_kses_post depending on context */
 echo rmbg_render_image_list_item($image_id, $ctx);
```

### 🟡 XSS — `image-background-remover.php:1480` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/image-background-remover.php
+++ b/image-background-remover.php
@@ -1480 +1480 @@
+// FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
 echo rmbg_render_pagination_html('bottom', $current_page, $total_pages, $images_per_page, $per_page_options, $active_filters);
```

### 🟡 SSRF — `image-background-remover.php:1981` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/image-background-remover.php
+++ b/image-background-remover.php
@@ -1981 +1981 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SSRF — `image-background-remover.php:2775` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/image-background-remover.php
+++ b/image-background-remover.php
@@ -2775 +2775 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($restore_url, array(
```

---

```
======================================
Round Summary

Target:          image-background-remover
Version:         1.1.7
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      echo rmbg_render_pagination_html('top', $current_page, $total_pages, $images_per
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
