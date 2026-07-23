# Vulnerability Scan Report — `disable-dashboard-for-woocommerce` v3.5.0

- Generated: 2026-07-23 13:02:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `359ed61a5e810a0305cc213698003952c85c5f514bdf7b73cb767d284b691ab9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 LFI — `includes/settings/class-disable-bloat-settings-plugin-data.php:132` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/settings/class-disable-bloat-settings-plugin-data.php
+++ b/includes/settings/class-disable-bloat-settings-plugin-data.php
@@ -132 +132 @@
+					// FIX: use an allowlist; validate_file($file_contents) and restrict to a known base dir
 					$file_contents = file_get_contents($temp_file_path);
```

### 🔵 XSS — `includes/settings/class-disable-bloat-settings-plugin-data.php:169` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print_r, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/settings/class-disable-bloat-settings-plugin-data.php
+++ b/includes/settings/class-disable-bloat-settings-plugin-data.php
@@ -169 +169 @@
+						// FIX: esc_html( $_FILES )   /* or esc_attr / wp_kses_post depending on context */
 						print_r($_FILES);
```

## Cross-verified false positives

### ⚫ XSS — `includes/freemius/includes/class-freemius.php:25324` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/includes/class-freemius.php
+++ b/includes/freemius/includes/class-freemius.php
@@ -25324 +25324 @@
+            // FIX: esc_html( $tabs_html )   /* or esc_attr / wp_kses_post depending on context */
             echo substr( trim( $tabs_html ), 0, - 6 );
```

### ⚫ XSS — `includes/freemius/templates/contact.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/freemius/templates/contact.php
+++ b/includes/freemius/templates/contact.php
@@ -83 +83 @@
+					// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 					src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

---

```
======================================
Round Summary

Target:          disable-dashboard-for-woocommerce
Version:         3.5.0
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      $file_contents = file_get_contents($temp_file_path);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
