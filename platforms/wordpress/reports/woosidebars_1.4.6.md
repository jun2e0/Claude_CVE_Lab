# Vulnerability Scan Report — `woosidebars` v1.4.6

- Generated: 2026-07-29 14:08:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `aa52068826a40c0454509fa7bd108b55208b1b2ace51e120e237273d3894cb35`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `classes/class-woo-conditions.php:802` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-woo-conditions.php
+++ b/classes/class-woo-conditions.php
@@ -802 +802 @@
+		// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 		echo $response;
```

---

```
======================================
Round Summary

Target:          woosidebars
Version:         1.4.6
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo $response;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
