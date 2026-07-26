# Vulnerability Scan Report — `callpage` v1.0.4.1

- Generated: 2026-07-26 08:26:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `802d2eca56c5b03009f667fc812986fdbfda44ee46c2c030e137fb81625edae6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### ⚪ XSS — `admin/partials/callpage-login-display.php:104` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/callpage-login-display.php
+++ b/admin/partials/callpage-login-display.php
@@ -104 +104 @@
+// FIX: esc_html( $_GET['settings-updated'] )   /* or esc_attr / wp_kses_post depending on context */
 <div id="cp-banner" class="wrap <?php if((isset($_GET['settings-updated']) && $_GET['settings-updated'] != null) || !empty($code_callpage)) echo "display-none" ?>">
```

### ⚪ XSS — `admin/partials/callpage-widget-admin-display.php:37` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/callpage-widget-admin-display.php
+++ b/admin/partials/callpage-widget-admin-display.php
@@ -37 +37 @@
+// FIX: esc_html( $_GET['settings-updated'] )   /* or esc_attr / wp_kses_post depending on context */
 <div id="cp-settings" class="wrap <?php if((isset($_GET['settings-updated']) && $_GET['settings-updated'] == null) && empty($code_callpage)) echo "display-none" ?>">
```

---

```
======================================
Round Summary

Target:          callpage
Version:         1.0.4.1
Finding:         xss via echo
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <div id="cp-banner" class="wrap <?php if((isset($_GET['settings-updated']) && $_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
