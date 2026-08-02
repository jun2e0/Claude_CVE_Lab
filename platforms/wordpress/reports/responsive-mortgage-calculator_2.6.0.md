# Vulnerability Scan Report — `responsive-mortgage-calculator` v2.6.0

- Generated: 2026-08-02 04:40:08Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `8e1aaaaecbf092a8e765ae83a6515583dae072583a9d59ba90bbb3a02952c562`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `includes/LiddMCDetails.php:141` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/LiddMCDetails.php
+++ b/includes/LiddMCDetails.php
@@ -141 +141 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option("liddmc_mortgage_calculator_options", $options);
```

### 🟢 DESERIALIZE — `includes/LiddMCDetails.php:143` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/includes/LiddMCDetails.php
+++ b/includes/LiddMCDetails.php
@@ -143 +143 @@
+// FIX: json_decode($options) OR unserialize($options, ['allowed_classes' => false])
 $options = unserialize($options);
```

### 🟢 OPTIONS_WRITE — `includes/LiddMCDetails.php:146` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/LiddMCDetails.php
+++ b/includes/LiddMCDetails.php
@@ -146 +146 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option("liddmc_mortgage_calculator_options", serialize($options));
```

---

```
======================================
Round Summary

Target:          responsive-mortgage-calculator
Version:         2.6.0
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      update_option("liddmc_mortgage_calculator_options", $options);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
