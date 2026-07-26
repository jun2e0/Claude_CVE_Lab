# Vulnerability Scan Report — `shareadraft` v1.7

- Generated: 2026-07-26 04:26:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `03125f408617761c8ee219c3538ea36beb40f2b5fd0aa436d28dfe9c7bbdd78b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `shareadraft.php:263` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/shareadraft.php
+++ b/shareadraft.php
@@ -263 +263 @@
+		// FIX: esc_html( $msg )   /* or esc_attr / wp_kses_post depending on context */
 		<div id="message" class="updated fade"><?php echo $msg; ?></div>
```

---

```
======================================
Round Summary

Target:          shareadraft
Version:         1.7
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <div id="message" class="updated fade"><?php echo $msg; ?></div>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
