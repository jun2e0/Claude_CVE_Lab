# Vulnerability Scan Report — `genesis-dambuster` v1.11.0

- Generated: 2026-08-17 06:23:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `66f1d3aa8007b6dd1d61d427bf44a398c63554a414ee7bc5c0a64cf4c07d29a7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `classes/class-admin.php:357` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class-admin.php
+++ b/classes/class-admin.php
@@ -357 +357 @@
+// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 printf('%1$s<form id="diy_options" method="post" %2$saction="%3$s"><div>%4$s%5$s</div>',
```

### ⚪ XSS — `classes/class-admin.php:93` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/class-admin.php
+++ b/classes/class-admin.php
@@ -93 +93 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		foreach ($this->messages as $message) print $message;
```

---

```
======================================
Round Summary

Target:          genesis-dambuster
Version:         1.11.0
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      printf('%1$s<form id="diy_options" method="post" %2$saction="%3$s"><div>%4$s%5$s
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
