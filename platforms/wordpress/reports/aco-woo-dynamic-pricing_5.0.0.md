# Vulnerability Scan Report — `aco-woo-dynamic-pricing` v5.0.0

- Generated: 2026-07-27 00:53:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d5e8e9da81b373f87c42e4e2a0fed00576656593c0921218dd2cb0fa994eebb3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/class-awdp-discount-old.php:2464` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-awdp-discount-old.php
+++ b/includes/class-awdp-discount-old.php
@@ -2464 +2464 @@
+// FIX: esc_html( $table )   /* or esc_attr / wp_kses_post depending on context */
 echo $table;
```

### 🟡 XSS — `includes/discount/class-awdp-discount-display.php:496` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/discount/class-awdp-discount-display.php
+++ b/includes/discount/class-awdp-discount-display.php
@@ -496 +496 @@
+// FIX: esc_html( $table )   /* or esc_attr / wp_kses_post depending on context */
 echo $table;
```

---

```
======================================
Round Summary

Target:          aco-woo-dynamic-pricing
Version:         5.0.0
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo $table;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
