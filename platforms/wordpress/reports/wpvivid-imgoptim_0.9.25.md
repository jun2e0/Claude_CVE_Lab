# Vulnerability Scan Report — `wpvivid-imgoptim` v0.9.25

- Generated: 2026-07-29 06:09:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `68b5951c2389b6dbd8ea1d8c267882371ca7b04554c61043d1ab85102c88cdb1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `includes/display/class-wpvivid-imgoptim-display.php:2566` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/display/class-wpvivid-imgoptim-display.php
+++ b/includes/display/class-wpvivid-imgoptim-display.php
@@ -2566 +2566 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 $file = fopen($path, 'r');
```

### 🟡 LFI — `includes/display/class-wpvivid-imgoptim-display.php:2653` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/display/class-wpvivid-imgoptim-display.php
+++ b/includes/display/class-wpvivid-imgoptim-display.php
@@ -2653 +2653 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 $file = fopen($path, 'r');
```

### 🟡 LFI — `includes/display/class-wpvivid-imgoptim-display.php:2742` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/display/class-wpvivid-imgoptim-display.php
+++ b/includes/display/class-wpvivid-imgoptim-display.php
@@ -2742 +2742 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 $file = fopen($path, 'r');
```

## Cross-verified false positives

### ⚫ XSS — `includes/display/class-wpvivid-imgoptim-license-display.php:253` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/display/class-wpvivid-imgoptim-license-display.php
+++ b/includes/display/class-wpvivid-imgoptim-license-display.php
@@ -253 +253 @@
+// FIX: esc_html( $ret )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($ret);
```

---

```
======================================
Round Summary

Target:          wpvivid-imgoptim
Version:         0.9.25
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      $file = fopen($path, 'r');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
