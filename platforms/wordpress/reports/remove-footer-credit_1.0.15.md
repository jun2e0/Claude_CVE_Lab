# Vulnerability Scan Report — `remove-footer-credit` v1.0.15

- Generated: 2026-07-29 10:12:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2703e10d853ee966cf365cdcd2ba9b276defda61f2451aa26b83ca419459d5d9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `remove-footer-credit.php:189` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/remove-footer-credit.php
+++ b/remove-footer-credit.php
@@ -189 +189 @@
+// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 include 'sections/' . $this->tabs[ $current_tab ]['path'];
```

## Cross-verified false positives

### ⚫ XSS — `sections/settings.php:1` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sections/settings.php
+++ b/sections/settings.php
@@ -1 +1 @@
+// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 <form method="post" action="<?php echo ( ( isset( $_SERVER['REQUEST_URI'] ) ) ? esc_attr( $_SERVER['REQUEST_URI'] ) : '' ); ?>" class="settings-form">
```

---

```
======================================
Round Summary

Target:          remove-footer-credit
Version:         1.0.15
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      include 'sections/' . $this->tabs[ $current_tab ]['path'];
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
