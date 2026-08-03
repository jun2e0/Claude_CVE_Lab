# Vulnerability Scan Report — `menu-by-user-roles` v2.0.4

- Generated: 2026-08-03 01:21:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `af251d6b805fca228815c8f06c1feae433cacc2ce3c23d04d954ace5020fcf2b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `menu-by-user-roles.php:56` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/menu-by-user-roles.php
+++ b/menu-by-user-roles.php
@@ -56 +56 @@
+// FIX: esc_html( $selected_roles )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="all" ' . (empty($selected_roles) || (is_array($selected_roles) && in_array('all', $selected_roles, true)) ? 'selected' : '') . '>All</option>';
```

---

```
======================================
Round Summary

Target:          menu-by-user-roles
Version:         2.0.4
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo '<option value="all" ' . (empty($selected_roles) || (is_array($selected_rol
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
