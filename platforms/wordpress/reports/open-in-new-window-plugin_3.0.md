# Vulnerability Scan Report — `open-in-new-window-plugin` v3.0

- Generated: 2026-08-04 12:22:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c6123863c3472a40d52cba2ded434a37f6bd488f9e0c280470ccac68256f40c9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `includes/oinw_options.php:42` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/oinw_options.php
+++ b/includes/oinw_options.php
@@ -42 +42 @@
+    // FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
     <input type="hidden" name="kpg_oinw_update" value="<?php echo $nonce;?>" />
```

---

```
======================================
Round Summary

Target:          open-in-new-window-plugin
Version:         3.0
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <input type="hidden" name="kpg_oinw_update" value="<?php echo $nonce;?>" />
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
