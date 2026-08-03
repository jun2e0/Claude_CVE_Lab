# Vulnerability Scan Report — `show-hidecollapse-expand` v1.3.0

- Generated: 2026-08-03 03:27:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cbc6918e28a3b0d27823f9fa8cc6839f59fa8d0b2d3aa9521fffa62be7e15f9e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `bg_show_hide.php:135` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/bg_show_hide.php
+++ b/bg_show_hide.php
@@ -135 +135 @@
-			update_option( "bg_shce_animationSpeed", intval(sanitize_text_field($_POST["bg_shce_speed"] )));			
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
+			update_option( "bg_shce_animationSpeed", intval(sanitize_text_field($_POST["bg_shce_speed"] )));
```

### 🔵 OPTIONS_WRITE — `bg_show_hide.php:146` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/bg_show_hide.php
+++ b/bg_show_hide.php
@@ -146 +146 @@
-			update_option( "bg_shce_animationEffect", sanitize_text_field($_POST["bg_shce_effect"]) );			
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
+			update_option( "bg_shce_animationEffect", sanitize_text_field($_POST["bg_shce_effect"]) );
```

---

```
======================================
Round Summary

Target:          show-hidecollapse-expand
Version:         1.3.0
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      update_option( "bg_shce_animationSpeed", intval(sanitize_text_field($_POST["bg_s
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
