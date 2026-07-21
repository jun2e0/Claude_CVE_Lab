# Vulnerability Scan Report — `ai-search` v1.25.0

- Generated: 2026-07-17 17:22:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8ae9bd6120df15794b040273bf776a8a9348a8518d95aa58bfbae9fb142f5fda`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `ai-search.php:1402` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ai-search.php
+++ b/ai-search.php
@@ -1402 +1402 @@
+// FIX: esc_html( $current_percent )   /* or esc_attr / wp_kses_post depending on context */
 <output id="ai-search-frontend-output" style="font-size: 16px; font-weight: 600; color: #2271b1;"><?php echo $current_percent; ?>%</output>
```

### 🟡 XSS — `ai-search.php:1551` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ai-search.php
+++ b/ai-search.php
@@ -1551 +1551 @@
+// FIX: esc_html( $current_threshold )   /* or esc_attr / wp_kses_post depending on context */
 updateIndicator(<?php echo $current_threshold; ?>);
```

---

```
======================================
Round Summary

Target:          ai-search
Version:         1.25.0
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <output id="ai-search-frontend-output" style="font-size: 16px; font-weight: 600;
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
