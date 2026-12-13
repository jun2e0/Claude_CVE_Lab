# Vulnerability Scan Report — `image-hover-effects` v5.6

- Generated: 2026-12-13 00:48:23Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9b5372655d83b640f0599a42ed3bb2d4d95b3a81ef48df9fbe59338d9b8ef860`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `plugin.class.php:38` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/plugin.class.php
+++ b/plugin.class.php
@@ -38 +38 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'la_caption_hover', $_REQUEST );
```

---

```
======================================
Round Summary

Target:          image-hover-effects
Version:         5.6
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_option( 'la_caption_hover', $_REQUEST );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
