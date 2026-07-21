# Vulnerability Scan Report — `wps-limit-login` v1.5.9.2

- Generated: 2026-07-17 08:43:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f8e3a0b7bf4b2c7329f42459d2bb64a6f53ba8713ad4abda5bcc65e56895cfcf`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 4 |

## Findings (candidates / confirmed)

### ⚪ XSS — `blocks/menu.php:7` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/blocks/menu.php
+++ b/blocks/menu.php
@@ -7 +7 @@
+		// FIX: esc_html( $_GET[ 'page' ] )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="wps-nav-menu <?php echo ( $_GET[ 'page' ] === 'wps-limit-login' && ! isset( $_GET[ 'tab' ] ) ) ? 'current' : ''; ?>">
```

### ⚪ XSS — `blocks/menu.php:20` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/blocks/menu.php
+++ b/blocks/menu.php
@@ -20 +20 @@
+		// FIX: esc_html( $_GET[ 'page' ] )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="wps-nav-menu <?php echo ( $_GET[ 'page' ] === 'wps-limit-login' && isset( $_GET[ 'tab' ] ) && $_GET[ 'tab' ] === 'whitelist' ) ? 'current' : ''; ?>">
```

### ⚪ XSS — `blocks/menu.php:33` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/blocks/menu.php
+++ b/blocks/menu.php
@@ -33 +33 @@
+		// FIX: esc_html( $_GET[ 'page' ] )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="wps-nav-menu <?php echo ( $_GET[ 'page' ] === 'wps-limit-login' && isset( $_GET[ 'tab' ] ) && $_GET[ 'tab' ] === 'blacklist' ) ? 'current' : ''; ?>">
```

### ⚪ XSS — `blocks/menu.php:46` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/blocks/menu.php
+++ b/blocks/menu.php
@@ -46 +46 @@
+		// FIX: esc_html( $_GET[ 'page' ] )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="wps-nav-menu <?php echo ( $_GET[ 'page' ] === 'wps-limit-login' && isset( $_GET[ 'tab' ] ) && $_GET[ 'tab' ] === 'log' ) ? 'current' : ''; ?> last-child">
```

---

```
======================================
Round Summary

Target:          wps-limit-login
Version:         1.5.9.2
Finding:         xss via echo
Status:          needs_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      <div class="wps-nav-menu <?php echo ( $_GET[ 'page' ] === 'wps-limit-login' && !
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
