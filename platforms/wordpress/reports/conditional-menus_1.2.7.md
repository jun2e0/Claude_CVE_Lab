# Vulnerability Scan Report — `conditional-menus` v1.2.7

- Generated: 2026-07-29 10:16:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1ad2b1c32dd5d0eeabb4d33991f045ece05e50f76abc4ab95e928febf0611d4a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `init.php:419` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -419 +419 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		echo $this->create_inner_page( $type[0], $type[1], $paged );
```

---

```
======================================
Round Summary

Target:          conditional-menus
Version:         1.2.7
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo $this->create_inner_page( $type[0], $type[1], $paged );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
