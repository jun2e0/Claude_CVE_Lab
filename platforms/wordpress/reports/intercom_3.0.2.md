# Vulnerability Scan Report — `intercom` v3.0.2

- Generated: 2026-12-12 11:37:32Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8531b4cd34a6d275fef1d9f66475231c0d3a88d43473f54788dfe0819c08f562`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `composer-setup.php:1628` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/composer-setup.php
+++ b/composer-setup.php
@@ -1628 +1628 @@
+        // FIX: use an allowlist; validate_file($envCertFile) and restrict to a known base dir
         if ($envCertFile && is_readable($envCertFile) && validateCaFile(file_get_contents($envCertFile))) {
```

### 🟢 XSS — `bootstrap.php:570` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/bootstrap.php
+++ b/bootstrap.php
@@ -570 +570 @@
+// FIX: esc_html( $settings_page )   /* or esc_attr / wp_kses_post depending on context */
 echo $settings_page->htmlUnclosed();
```

### 🟢 OPTIONS_WRITE — `bootstrap.php:586` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/bootstrap.php
+++ b/bootstrap.php
@@ -586 +586 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option("intercom", $options);
```

---

```
======================================
Round Summary

Target:          intercom
Version:         3.0.2
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      if ($envCertFile && is_readable($envCertFile) && validateCaFile(file_get_content
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
