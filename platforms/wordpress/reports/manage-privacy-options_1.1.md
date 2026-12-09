# Vulnerability Scan Report — `manage-privacy-options` v1.1

- Generated: 2026-12-09 10:44:36Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0925fb42d3b2779e80ac677debe3176b4d5109324358c884eb838c631896cf61`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `baw-manage-privacy-options.php:71` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/baw-manage-privacy-options.php
+++ b/baw-manage-privacy-options.php
@@ -71 +71 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'roles_for_privacy_policy', $allowed_roles );
```

---

```
======================================
Round Summary

Target:          manage-privacy-options
Version:         1.1
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_option( 'roles_for_privacy_policy', $allowed_roles );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
