# Vulnerability Scan Report — `az-video-and-audio-player-addon-for-elementor` v3.2.0

- Generated: 2026-07-24 18:24:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `39faf597c2ffc6a582c31ee2afe6043e8812af1cfde6c23eff66b41dfa9841d5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🔵 RCE — `includes/playlist/class-playlist-metaboxes.php:143` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/playlist/class-playlist-metaboxes.php
+++ b/includes/playlist/class-playlist-metaboxes.php
@@ -143 +143 @@
+                    // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitize ) + allowlist
                     ? call_user_func( $sanitize, wp_unslash( $_POST[ $meta_key ] ) )
```

### 🔵 RCE — `includes/playlist/class-playlist-metaboxes.php:189` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/playlist/class-playlist-metaboxes.php
+++ b/includes/playlist/class-playlist-metaboxes.php
@@ -189 +189 @@
+            // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $raw ) + allowlist
             $raw      = isset( $fields[ $field ] ) ? call_user_func( $sanitize, $fields[ $field ] ) : '';
```

---

```
======================================
Round Summary

Target:          az-video-and-audio-player-addon-for-elementor
Version:         3.2.0
Finding:         rce via call_user_func
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      ? call_user_func( $sanitize, wp_unslash( $_POST[ $meta_key ] ) )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
