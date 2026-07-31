# Vulnerability Scan Report — `mechanic-visitor-counter` v3.3.3

- Generated: 2026-07-31 14:57:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a50e9d62d1256d38d01aa5ac38a90bb3a59e89ff7d4c8d38a688c4b1b149e1ef`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `wp-statsmechanic.php:276` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-statsmechanic.php
+++ b/wp-statsmechanic.php
@@ -276 +276 @@
+// FIX: esc_html( $ip )   /* or esc_attr / wp_kses_post depending on context */
 <div id="mvcip"><?php _e('Your IP Address:', 'wp-statsmechanic'); ?> <?php echo $ip ?></div>
```

---

```
======================================
Round Summary

Target:          mechanic-visitor-counter
Version:         3.3.3
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <div id="mvcip"><?php _e('Your IP Address:', 'wp-statsmechanic'); ?> <?php echo 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
