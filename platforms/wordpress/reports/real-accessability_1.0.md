# Vulnerability Scan Report — `real-accessability` v1.0

- Generated: 2026-08-14 04:55:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `eba279353c0b8c7dec5bead1bcd73e416bd76b633e45ea0b0ddbe253311ec0a5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `support.php:3` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/support.php
+++ b/support.php
@@ -3 +3 @@
+// FIX: esc_html( $_SERVER['SERVER_NAME'] )   /* or esc_attr / wp_kses_post depending on context */
 <title><?php echo str_replace("www.","",$_SERVER['SERVER_NAME']); ?> Real Accessability Screen Reader Support</title>
```

---

```
======================================
Round Summary

Target:          real-accessability
Version:         1.0
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <title><?php echo str_replace("www.","",$_SERVER['SERVER_NAME']); ?> Real Access
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
