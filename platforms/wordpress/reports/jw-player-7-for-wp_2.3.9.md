# Vulnerability Scan Report — `jw-player-7-for-wp` v2.3.9

- Generated: 2026-07-26 04:31:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `48f5be06e03876555e4bf387753d8fece51638417ef6e18a1c3cd55824f8627d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `jw-widget/jwppp-carousel-config.php:30` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/jw-widget/jwppp-carousel-config.php
+++ b/jw-widget/jwppp-carousel-config.php
@@ -30 +30 @@
+// FIX: esc_html( $title )   /* or esc_attr / wp_kses_post depending on context */
 echo '"header": ' . wp_json_encode( $title ) . ',';
```

---

```
======================================
Round Summary

Target:          jw-player-7-for-wp
Version:         2.3.9
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo '"header": ' . wp_json_encode( $title ) . ',';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
