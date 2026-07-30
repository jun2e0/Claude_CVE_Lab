# Vulnerability Scan Report — `music-player-for-easy-digital-downloads` v1.4.9

- Generated: 2026-07-30 00:05:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `43918fac7a0356abe0cc92345b6e10d867a2341ce92a43928f1f42ed61b8ed33`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `feedback/cp-feedback.php:77` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/feedback/cp-feedback.php
+++ b/feedback/cp-feedback.php
@@ -77 +77 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

## Cross-verified false positives

### ⚫ XSS — `eddmp.php:931` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/eddmp.php
+++ b/eddmp.php
@@ -931 +931 @@
+					// FIX: esc_html( $file['download'] )   /* or esc_attr / wp_kses_post depending on context */
 					print '<div class="eddmp-player-container download-' . esc_attr( $file['download'] ) . '" ' . ( $loop ? 'data-loop="1"' : '' ) . '>' . $audio_tag . '</div><div class="eddmp-player-title">' . esc_html( $title ) . ( 'all' != $player_controls ? '<span class="eddmp-file-duration">' . esc_html( $duration ) . '</span>' : '' ) . '</div><div style="clear:both;"></div>'; // phpcs:ignore WordPress.Security.EscapeOutput
```

---

```
======================================
Round Summary

Target:          music-player-for-easy-digital-downloads
Version:         1.4.9
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      $response = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
