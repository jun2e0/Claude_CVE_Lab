# Vulnerability Scan Report — `slightly-troublesome-permalink` v1.2.0

- Generated: 2026-08-04 04:49:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8d71d4a6042c92de904cba773d6ec6e70e60f60f2e27559f9ac5ed617ad8ebcb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `slightly-troublesome-permalink.php:563` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/slightly-troublesome-permalink.php
+++ b/slightly-troublesome-permalink.php
@@ -563 +563 @@
+// FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
 echo $out;
```

## Cross-verified false positives

### ⚫ XSS — `slightly-troublesome-permalink.php:544` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/slightly-troublesome-permalink.php
+++ b/slightly-troublesome-permalink.php
@@ -544 +544 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 <li class="cat-item-<?php echo $id; ?>"><span><?php echo esc_html( $this->categories[$id]->name ); ?></span></li>
```

---

```
======================================
Round Summary

Target:          slightly-troublesome-permalink
Version:         1.2.0
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      echo $out;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
