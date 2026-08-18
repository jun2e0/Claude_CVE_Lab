# Vulnerability Scan Report — `pushalert-web-push-notifications` v2.9.0

- Generated: 2026-08-18 00:31:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9982528a4f603ff71e199591749680401f47576c1234769880acc7ee1454eed3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 2 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `sw.php:7` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/sw.php
+++ b/sw.php
@@ -7 +7 @@
+// FIX: esc_html( $config_id )   /* or esc_attr / wp_kses_post depending on context */
 importScripts("https://cdn.pushalert.co/sw-<?php echo $config_id?>.js");
```

### ⚪ HEADER_INJECTION — `pushalert.php:1155` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/pushalert.php
+++ b/pushalert.php
@@ -1155 +1155 @@
+        // FIX: strip CR/LF and sanitize before header( $check_pushalert_woo )
         setcookie('pushalert_woo', $check_pushalert_woo, time() + 86400, COOKIEPATH, COOKIE_DOMAIN);
```

### 🔶 XSS — `pushalert.php:269` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=pushalert_config_id)

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `pushalert.php:1818` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in pushalert_general_settings_callback (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          pushalert-web-push-notifications
Version:         2.9.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      importScripts("https://cdn.pushalert.co/sw-<?php echo $config_id?>.js");
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
