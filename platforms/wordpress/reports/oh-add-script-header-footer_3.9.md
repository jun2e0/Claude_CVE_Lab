# Vulnerability Scan Report — `oh-add-script-header-footer` v3.9

- Generated: 2026-08-03 05:27:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `becba478dcc879f295ee33975b15633b1a04e04ce4572d2cbc1f136d0ffa461b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `oh-add-script-header-footer.php:66` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/oh-add-script-header-footer.php
+++ b/oh-add-script-header-footer.php
@@ -66 +66 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo stripslashes( $output );
```

### 🟢 XSS — `oh-add-script-header-footer.php:95` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/oh-add-script-header-footer.php
+++ b/oh-add-script-header-footer.php
@@ -95 +95 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo stripslashes( $output );
```

## Cross-verified false positives

### ⚫ SSRF — `oh-settings-page.php:145` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/oh-settings-page.php
+++ b/oh-settings-page.php
@@ -145 +145 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(SOGO_HEADER_FOOTER_STORE_URL,
```

---

```
======================================
Round Summary

Target:          oh-add-script-header-footer
Version:         3.9
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      echo stripslashes( $output );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
