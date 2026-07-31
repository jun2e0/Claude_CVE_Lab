# Vulnerability Scan Report — `better-search-replace` v1.4.11

- Generated: 2026-07-31 12:29:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `eec185472be4ca570468b8f12dcd4f222930eaa786057cc31da1d9a86f0c8af3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ LFI — `templates/bsr-dashboard.php:97` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/bsr-dashboard.php
+++ b/templates/bsr-dashboard.php
@@ -97 +97 @@
+// FIX: use an allowlist; validate_file($bsr_template) and restrict to a known base dir
 include $bsr_template;
```

### ⚫ XSS — `includes/class-bsr-admin.php:396` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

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
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
