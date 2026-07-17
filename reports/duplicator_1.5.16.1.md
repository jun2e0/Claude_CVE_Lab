# Vulnerability Scan Report — `duplicator` v1.5.16.1

- Generated: 2026-07-17 02:43:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e9fa9b7926a7fe7c802b92789d32d6ec8114d3809e80b759d48fcca628ee27b7`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `deactivation.php:430` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/deactivation.php
+++ b/deactivation.php
@@ -430 +430 @@
+// FIX: wp_http_validate_url( $raw_response ) + host allowlist before the request
 $raw_response = wp_remote_post(
```

### 🟡 XSS — `installer/dup-installer/templates/default/pages-parts/head/server-details.php:17` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/installer/dup-installer/templates/default/pages-parts/head/server-details.php
+++ b/installer/dup-installer/templates/default/pages-parts/head/server-details.php
@@ -17 +17 @@
+// FIX: esc_html( $_SERVER['SERVER_SOFTWARE'] )   /* or esc_attr / wp_kses_post depending on context */
 <label>Web Server:</label>              <?php echo DUPX_U::esc_html($_SERVER['SERVER_SOFTWARE']); ?><br/>
```

### 🟡 XSS — `installer/dup-installer/templates/default/pages-parts/step1/database-tabs/cpanel-panel.php:39` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/installer/dup-installer/templates/default/pages-parts/step1/database-tabs/cpanel-panel.php
+++ b/installer/dup-installer/templates/default/pages-parts/step1/database-tabs/cpanel-panel.php
@@ -39 +39 @@
+// FIX: esc_html( $cpanelURL )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo $cpanelURL; ?>" target="cpanel">[<?php echo DUPX_U::esc_html($currentHostUrl); ?>:2083]</a><br/>
```

### ⚪ XSS — `views/tools/diagnostics/logging.php:163` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/tools/diagnostics/logging.php
+++ b/views/tools/diagnostics/logging.php
@@ -163 +163 @@
+// FIX: esc_html( $refresh )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" id="refresh" name="refresh" value="<?php echo ($refresh) ? 1 : 0 ?>" />
```

### ⚪ XSS — `views/tools/diagnostics/logging.php:164` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/tools/diagnostics/logging.php
+++ b/views/tools/diagnostics/logging.php
@@ -164 +164 @@
+// FIX: esc_html( $auto )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" id="auto" name="auto" value="<?php echo ($auto) ? 1 : 0 ?>" />
```

---

```
======================================
Round Summary

Target:          duplicator
Version:         1.5.16.1
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      $raw_response = wp_remote_post(
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
