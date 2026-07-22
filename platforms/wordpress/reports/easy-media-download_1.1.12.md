# Vulnerability Scan Report — `easy-media-download` v1.1.12

- Generated: 2026-07-22 08:06:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2b62a487285634835800ee3b96fc8ca64a900cbf1edc3e4ab8a56984bed3463c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `main.php:137` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main.php
+++ b/main.php
@@ -137 +137 @@
+                            // FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
                             <form method="post" action="<?php echo $_SERVER["REQUEST_URI"]; ?>">
```

---

```
======================================
Round Summary

Target:          easy-media-download
Version:         1.1.12
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <form method="post" action="<?php echo $_SERVER["REQUEST_URI"]; ?>">
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
