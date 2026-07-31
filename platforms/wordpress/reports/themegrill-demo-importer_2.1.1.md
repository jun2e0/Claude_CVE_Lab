# Vulnerability Scan Report — `themegrill-demo-importer` v2.1.1

- Generated: 2026-07-31 01:51:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1d43ee795c88afcf3a52aa45a2df1855c2c06520e42a813a53dc1e3c3c2d95b4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `src/Controllers/ImportController.php:110` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/Controllers/ImportController.php
+++ b/src/Controllers/ImportController.php
@@ -110 +110 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'tdi_allow_contribution', $allow ? 'yes' : 'no' );
```

---

```
======================================
Round Summary

Target:          themegrill-demo-importer
Version:         2.1.1
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_option( 'tdi_allow_contribution', $allow ? 'yes' : 'no' );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
