# Vulnerability Scan Report — `real-time-find-and-replace` v4.3

- Generated: 2026-07-31 11:51:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f8761d40e9e716181a134a04e24cd0b5b4c2d6b79fedb5b25de2cd2fca6c4e46`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `real-time-find-and-replace.php:87` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/real-time-find-and-replace.php
+++ b/real-time-find-and-replace.php
@@ -87 +87 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'far_plugin_settings', $_POST );
```

## Cross-verified false positives

### ⚫ XSS — `real-time-find-and-replace.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/real-time-find-and-replace.php
+++ b/real-time-find-and-replace.php
@@ -99 +99 @@
+		// FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
 		<form method="post" action="<?php echo esc_url( $_SERVER["REQUEST_URI"] ); ?>">
```

---

```
======================================
Round Summary

Target:          real-time-find-and-replace
Version:         4.3
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      update_option( 'far_plugin_settings', $_POST );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
