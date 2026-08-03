# Vulnerability Scan Report — `hkdev-maintenance-mode` v3.1.3

- Generated: 2026-08-03 10:14:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7c8749948ba16bb71853ba7669198e900b139dd9aebcb7822135e377fa67ab42`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `class-hkdev-maintenance-mode.php:1512` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class-hkdev-maintenance-mode.php
+++ b/class-hkdev-maintenance-mode.php
@@ -1512 +1512 @@
+// FIX: esc_html( $options )   /* or esc_attr / wp_kses_post depending on context */
 echo $options;
```

## Cross-verified false positives

### ⚫ XSS — `class-hkdev-maintenance-mode.php:1427` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class-hkdev-maintenance-mode.php
+++ b/class-hkdev-maintenance-mode.php
@@ -1427 +1427 @@
+                // FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
                 <form method="post" action="<?php echo htmlspecialchars($_SERVER["REQUEST_URI"]); ?>" >
```

---

```
======================================
Round Summary

Target:          hkdev-maintenance-mode
Version:         3.1.3
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      echo $options;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
