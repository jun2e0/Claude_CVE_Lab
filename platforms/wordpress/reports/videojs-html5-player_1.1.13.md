# Vulnerability Scan Report — `videojs-html5-player` v1.1.13

- Generated: 2026-07-23 05:16:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d9113b8da98b3b46249869195a434395a2ca8d7a071a7607c7b2570e6754c19c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `videojs-html5-player.php:190` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/videojs-html5-player.php
+++ b/videojs-html5-player.php
@@ -190 +190 @@
+                                // FIX: esc_html( $load_scripts_globally )   /* or esc_attr / wp_kses_post depending on context */
                                 <input name="load_scripts_globally" type="checkbox" id="load_scripts_globally" <?php if ($load_scripts_globally == '1') echo ' checked="checked"'; ?> value="1">
```

---

```
======================================
Round Summary

Target:          videojs-html5-player
Version:         1.1.13
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <input name="load_scripts_globally" type="checkbox" id="load_scripts_globally" <
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
