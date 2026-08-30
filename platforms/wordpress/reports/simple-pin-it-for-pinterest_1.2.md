# Vulnerability Scan Report — `simple-pin-it-for-pinterest` v1.2

- Generated: 2026-08-28 13:25:11Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c89489e95279688745cd676beeeef023a7fe068e96a6e51a6c73d10cef4d8edf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `pin-or-save-button-for-pinterest.php:174` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/pin-or-save-button-for-pinterest.php
+++ b/pin-or-save-button-for-pinterest.php
@@ -174 +174 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $result5 = update_option('pinsavepinterest_autohide', $autohide);
```

### 🔶 RCE — `pin-or-save-button-for-pinterest.php:98` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from STORED(2nd-order) in pinsavepinterest_add_pin_it_button_to_images - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          simple-pin-it-for-pinterest
Version:         1.2
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $result5 = update_option('pinsavepinterest_autohide', $autohide);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
