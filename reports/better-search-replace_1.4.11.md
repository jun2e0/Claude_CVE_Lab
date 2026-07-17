# Vulnerability Scan Report — `better-search-replace` v1.4.11

- Generated: 2026-07-17 02:41:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `eec185472be4ca570468b8f12dcd4f222930eaa786057cc31da1d9a86f0c8af3`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `templates/bsr-dashboard.php:97` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/bsr-dashboard.php
+++ b/templates/bsr-dashboard.php
@@ -97 +97 @@
+// FIX: use an allowlist; validate_file($bsr_template) and restrict to a known base dir
 include $bsr_template;
```

## Cross-verified false positives

### ⚫ XSS — `includes/class-bsr-admin.php:396` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-bsr-admin.php
+++ b/includes/class-bsr-admin.php
@@ -396 +396 @@
+		// FIX: esc_html( $sysinfo )   /* or esc_attr / wp_kses_post depending on context */
 		echo esc_html( wp_strip_all_tags( $sysinfo ) );
```

---

```
======================================
Round Summary

Target:          better-search-replace
Version:         1.4.11
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      include $bsr_template;
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
