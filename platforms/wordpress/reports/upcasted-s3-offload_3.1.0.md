# Vulnerability Scan Report — `upcasted-s3-offload` v3.1.0

- Generated: 2026-08-21 05:44:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c9a2f281c1e9a144714e227c7e2d07b1d8bd9aceaf7cb711b1c080ee2c9ffcf9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `admin/class-upcasted-offload-admin.php:108` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/class-upcasted-offload-admin.php
+++ b/admin/class-upcasted-offload-admin.php
@@ -108 +108 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 if ( update_option( UPCASTED_SELECTED_S3_PROVIDER, $selected_s3_provider ) ) {
```

### 🟢 OPTIONS_WRITE — `admin/class-upcasted-offload-admin.php:145` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/class-upcasted-offload-admin.php
+++ b/admin/class-upcasted-offload-admin.php
@@ -145 +145 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 if ( update_option( UPCASTED_S3_OFFLOAD_SETTINGS, $options ) ) {
```

---

```
======================================
Round Summary

Target:          upcasted-s3-offload
Version:         3.1.0
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      if ( update_option( UPCASTED_SELECTED_S3_PROVIDER, $selected_s3_provider ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
