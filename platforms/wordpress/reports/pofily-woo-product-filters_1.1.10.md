# Vulnerability Scan Report — `pofily-woo-product-filters` v1.1.10

- Generated: 2026-08-24 00:10:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a210ab203a7f2db4bfb3b2d9ba7ef66500bdac58e20ccb4cb24dfce67da0f697`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `admin/class-woo-product-filters-admin.php:1131` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/class-woo-product-filters-admin.php
+++ b/admin/class-woo-product-filters-admin.php
@@ -1131 +1131 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'viwcpf_setting_params', $viwcpf_new_settings );
```

---

```
======================================
Round Summary

Target:          pofily-woo-product-filters
Version:         1.1.10
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_option( 'viwcpf_setting_params', $viwcpf_new_settings );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
