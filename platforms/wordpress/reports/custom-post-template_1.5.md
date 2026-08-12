# Vulnerability Scan Report — `custom-post-template` v1.5

- Generated: 2026-08-12 04:31:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `aeb374cc07772b8a16e8818d36719dead3be05a23d84f5c13b1e03870c4eed48`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `plugin.php:616` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/plugin.php
+++ b/plugin.php
@@ -616 +616 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option ('widget_config_'.$this->id ($position), $this->save ($data));
```

---

```
======================================
Round Summary

Target:          custom-post-template
Version:         1.5
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_option ('widget_config_'.$this->id ($position), $this->save ($data));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
