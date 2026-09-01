# Vulnerability Scan Report — `posts-data-table` v1.4.12

- Generated: 2026-09-01 04:28:24Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dc7c0b208130103ef38b266236328f0e75eff329ac1fa95e93e6072ad4ab612b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `dependencies/barn2/barn2-lib/src/Plugin/License/Admin/License_Notices.php:191` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_dismiss_notice is [NO-GUARD | CRITICAL] with guard=wp_ajax_barn2_dismiss_notice and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          posts-data-table
Version:         1.4.12
Finding:         broken_access_control via content / user write
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      \update_user_meta(\get_current_user_id(), $this->options['option_prefix'] . '_' 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
