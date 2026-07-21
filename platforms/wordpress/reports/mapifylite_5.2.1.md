# Vulnerability Scan Report — `mapifylite` v5.2.1

- Generated: 2026-07-18 07:09:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `65ed60b0ce73d9545f7ed6bf2f0a12ba6fd4cc59c948711208d7ba75612cf91d`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 4 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `modules/og-meta.php:39` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/modules/og-meta.php
+++ b/modules/og-meta.php
@@ -39 +39 @@
+	// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 	<meta property="og:url" content="<?php echo $url; ?>" />
```

### 🟠 XSS — `modules/og-meta.php:40` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/modules/og-meta.php
+++ b/modules/og-meta.php
@@ -40 +40 @@
+	// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 	<link rel='canonical' href='<?php echo $url; ?>' />
```

### 🟡 SSRF — `lib/acf-mapifylite/admin/class-acf-mapifylite-admin.php:165` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/acf-mapifylite/admin/class-acf-mapifylite-admin.php
+++ b/lib/acf-mapifylite/admin/class-acf-mapifylite-admin.php
@@ -165 +165 @@
+// FIX: wp_http_validate_url( $wp_response ) + host allowlist before the request
 $wp_response       = wp_remote_get( $url, array( 'sslverify' => false, 'timeout' => 90 ) ); // the timeout is in seconds.
```

### 🟡 SSRF — `lib/acf-mapifylite/admin/class-acf-mapifylite-admin.php:194` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/acf-mapifylite/admin/class-acf-mapifylite-admin.php
+++ b/lib/acf-mapifylite/admin/class-acf-mapifylite-admin.php
@@ -194 +194 @@
+// FIX: wp_http_validate_url( $wp_response ) + host allowlist before the request
 $wp_response       = wp_remote_get( $url, array( 'sslverify' => false, 'timeout' => 90 ) ); // the timeout is in seconds.
```

### 🟡 LFI — `lib/acf-mapifylite/admin/class-acf-mapifylite-admin.php:260` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/acf-mapifylite/admin/class-acf-mapifylite-admin.php
+++ b/lib/acf-mapifylite/admin/class-acf-mapifylite-admin.php
@@ -260 +260 @@
+// FIX: use an allowlist; validate_file($downloaded) and restrict to a known base dir
 $downloaded = file_put_contents( $destination, file_get_contents( $tile_url ) );
```

### 🟡 XSS — `lib/advanced-custom-fields/includes/admin/post-types/admin-field-group.php:561` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/advanced-custom-fields/includes/admin/post-types/admin-field-group.php
+++ b/lib/advanced-custom-fields/includes/admin/post-types/admin-field-group.php
@@ -561 +561 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '' .
```

## Cross-verified false positives

### ⚫ XSS — `templates/map.js.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/map.js.php
+++ b/templates/map.js.php
@@ -70 +70 @@
+					// FIX: esc_html( $_GET['mpfy-pin'] )   /* or esc_attr / wp_kses_post depending on context */
 					focusPin( <?php echo intval( $_GET['mpfy-pin'] ); ?>, <?php echo json_encode( isset( $_GET['mpfy-tooltip'] ) ); ?> );
```

---

```
======================================
Round Summary

Target:          mapifylite
Version:         5.2.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 1
Root Cause:      <meta property="og:url" content="<?php echo $url; ?>" />
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
