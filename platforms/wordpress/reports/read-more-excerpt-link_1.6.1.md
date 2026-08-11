# Vulnerability Scan Report — `read-more-excerpt-link` v1.6.1

- Generated: 2026-08-11 08:32:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7929ecd21b0459d4305d963f1920d4a493857b89f614b0dd347c8a597d63bc21`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `read-more-excerpt-link.php:114` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/read-more-excerpt-link.php
+++ b/read-more-excerpt-link.php
@@ -114 +114 @@
+// FIX: esc_html( $link_val )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" name="read_more_excerpt_link_text" value="<?php echo $link_val; ?>" size="20" placeholder="Read More" class="medium-text">
```

### 🟡 XSS — `read-more-excerpt-link.php:123` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/read-more-excerpt-link.php
+++ b/read-more-excerpt-link.php
@@ -123 +123 @@
+// FIX: esc_html( $length_val )   /* or esc_attr / wp_kses_post depending on context */
 <input type="number" name="read_more_excerpt_word_length" value="<?php echo $length_val; ?>" size="5" step="1" min="1" placeholder="55" class="medium-text">
```

---

```
======================================
Round Summary

Target:          read-more-excerpt-link
Version:         1.6.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <input type="text" name="read_more_excerpt_link_text" value="<?php echo $link_va
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
