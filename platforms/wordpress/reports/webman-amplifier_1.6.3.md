# Vulnerability Scan Report — `webman-amplifier` v1.6.3

- Generated: 2026-08-11 05:20:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e88a8d35356cf99111f06daec4b009e34d31c2ca9fd0d657f6df4889267a938c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `class-wm-amplifier.php:226` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class-wm-amplifier.php
+++ b/class-wm-amplifier.php
@@ -226 +226 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'wmamp-permalinks', $permalinks );
```

### 🔵 OPTIONS_WRITE — `includes/icons/class-icon-font.php:677` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/icons/class-icon-font.php
+++ b/includes/icons/class-icon-font.php
@@ -677 +677 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'wmamp-font-zip', $attachment );
```

---

```
======================================
Round Summary

Target:          webman-amplifier
Version:         1.6.3
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      update_option( 'wmamp-permalinks', $permalinks );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
