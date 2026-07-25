# Vulnerability Scan Report — `wp-post-hide` v2.0.4

- Generated: 2026-07-25 01:45:23Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `49dae8a4a09993315c4192bf486566ad411c32c2c40a5dab77b0071f8c50a5a4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 4 |

## Findings (candidates / confirmed)

### ⚪ XSS — `templates/xswphp-support.php:22` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/xswphp-support.php
+++ b/templates/xswphp-support.php
@@ -22 +22 @@
+			// FIX: esc_html( $selected_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab <?php echo ( 'report' === $selected_tab ) ? 'nav-tab-active' : ''; ?>" href="?page=xswphp-support&tab=report" class="nav-tab">
```

### ⚪ XSS — `templates/xswphp-support.php:25` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/xswphp-support.php
+++ b/templates/xswphp-support.php
@@ -25 +25 @@
+			// FIX: esc_html( $selected_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab <?php echo ( 'request' === $selected_tab ) ? 'nav-tab-active' : ''; ?>" href="?page=xswphp-support&tab=request" class="nav-tab">
```

### ⚪ XSS — `templates/xswphp-support.php:28` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/xswphp-support.php
+++ b/templates/xswphp-support.php
@@ -28 +28 @@
+			// FIX: esc_html( $selected_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab <?php echo ( 'hire' === $selected_tab ) ? 'nav-tab-active' : ''; ?>" href="?page=xswphp-support&tab=hire" class="nav-tab">
```

### ⚪ XSS — `templates/xswphp-support.php:31` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/xswphp-support.php
+++ b/templates/xswphp-support.php
@@ -31 +31 @@
+			// FIX: esc_html( $selected_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab <?php echo ( 'review' === $selected_tab ) ? 'nav-tab-active' : ''; ?>" href="?page=xswphp-support&tab=review" class="nav-tab">
```

---

```
======================================
Round Summary

Target:          wp-post-hide
Version:         2.0.4
Finding:         xss via echo
Status:          needs_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      <a class="nav-tab <?php echo ( 'report' === $selected_tab ) ? 'nav-tab-active' :
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
