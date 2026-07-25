# Vulnerability Scan Report — `wonderplugin-video-embed` v2.4

- Generated: 2026-07-25 02:03:08Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `daad7a43c1e1a3080dd2da36f1451ac405a46f75a99a3b14c1c5fd4eba90872e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `app/class-wonderplugin-videoembed-view.php:449` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/class-wonderplugin-videoembed-view.php
+++ b/app/class-wonderplugin-videoembed-view.php
@@ -449 +449 @@
+				// FIX: esc_html( $ret['message'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<div class="error"><p>' . $ret['message'] . '</p></div>';
```

---

```
======================================
Round Summary

Target:          wonderplugin-video-embed
Version:         2.4
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo '<div class="error"><p>' . $ret['message'] . '</p></div>';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
