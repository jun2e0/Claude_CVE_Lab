# Vulnerability Scan Report — `wp-most-popular` v0.3.1

- Generated: 2026-12-12 11:21:42Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b0b7220dc2de71f55f3113beaa52bf996728296425b89d33c077c33bd9628245`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `wp-most-popular.php:42` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp-most-popular.php
+++ b/wp-most-popular.php
@@ -42 +42 @@
+			// FIX: esc_html( $_POST['token'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( ! wp_verify_nonce( $_POST['token'], 'wmp_token' ) ) die();
```

---

```
======================================
Round Summary

Target:          wp-most-popular
Version:         0.3.1
Finding:         xss via die/exit
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      if ( ! wp_verify_nonce( $_POST['token'], 'wmp_token' ) ) die();
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
