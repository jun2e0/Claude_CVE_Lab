# Vulnerability Scan Report — `catch-sticky-menu` v2.0

- Generated: 2026-08-17 04:39:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `09aef7df44f03095c8f23f47670beeb5d13c048b24747c9a7da90918395d0914`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `includes/ctp-tabs-removal.php:80` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/ctp-tabs-removal.php
+++ b/includes/ctp-tabs-removal.php
@@ -80 +80 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 if (update_option('ctp_options', $option_value)) {
```

## Cross-verified false positives

### ⚫ XSS — `includes/ctp-tabs-removal.php:81` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/ctp-tabs-removal.php
+++ b/includes/ctp-tabs-removal.php
@@ -81 +81 @@
+				// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 				echo esc_html((string) $value);
```

---

```
======================================
Round Summary

Target:          catch-sticky-menu
Version:         2.0
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      if (update_option('ctp_options', $option_value)) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
