# Vulnerability Scan Report — `podcast-player` v8.3.0

- Generated: 2026-07-25 12:15:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `900d7c74ccd77236ad68dbe5d6f7facc40a00a821a85f3c7280e080cc1cfbc41`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `frontend/inc/class-feed.php:159` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/frontend/inc/class-feed.php
+++ b/frontend/inc/class-feed.php
@@ -159 +159 @@
+				// FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
 				echo apply_filters( 'podcast_player_feed_error_msg', '', $error, $args );
```

## Cross-verified false positives

### ⚫ XSS — `backend/inc/class-shortcode.php:356` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/backend/inc/class-shortcode.php
+++ b/backend/inc/class-shortcode.php
@@ -356 +356 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( array(
```

---

```
======================================
Round Summary

Target:          podcast-player
Version:         8.3.0
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      echo apply_filters( 'podcast_player_feed_error_msg', '', $error, $args );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
