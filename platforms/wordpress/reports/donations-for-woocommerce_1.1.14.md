# Vulnerability Scan Report — `donations-for-woocommerce` v1.1.14

- Generated: 2026-08-03 10:42:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `48dd07d78526ca3422e7765ebdd3b33a2d9d485c4d2c8ea5ef74d5971bfdba5e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `donations-for-woocommerce.php:260` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $options)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/donations-for-woocommerce.php
+++ b/donations-for-woocommerce.php
@@ -260 +260 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option('hm_wcdon_options', array_merge($defaultOptions, array_intersect_key($options, $defaultOptions)), false);
```

### 🟣 BROKEN_ACCESS_CONTROL — `donations-for-woocommerce.php:282` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hm_wcdon_rd_notice_hide`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax hm_wcdon_rd_notice_hide() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          donations-for-woocommerce
Version:         1.1.14
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      return update_option('hm_wcdon_options', array_merge($defaultOptions, array_inte
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
