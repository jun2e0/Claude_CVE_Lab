# Vulnerability Scan Report — `blackhole-bad-bots` v3.8.2

- Generated: 2026-08-03 03:26:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4645a7af0e1c8aa838e446b2212bffd66caf5fa25e17a31c9de37cf6e8c811f4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `inc/settings-reset.php:27` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/settings-reset.php
+++ b/inc/settings-reset.php
@@ -27 +27 @@
+// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo blackhole_dismiss_notice_link($page); ?>
```

---

```
======================================
Round Summary

Target:          blackhole-bad-bots
Version:         3.8.2
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <?php echo blackhole_dismiss_notice_link($page); ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
