# Vulnerability Scan Report — `blockstrap-page-builder-blocks` v0.1.56

- Generated: 2026-08-18 00:26:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `848dffb7a2437391bef60a77b349b461fd3199bf36154ed2ec33695e23b00154`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `classes/class-blockstrap-blocks-admin.php:78` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler theme_notice is [ANY-LOGGED-IN? | HIGH] with guard=blockstrap-blocks-dismiss-nonce and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          blockstrap-page-builder-blocks
Version:         0.1.56
Finding:         broken_access_control via fixed option / meta write
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_option( 'blockstrap_blocks_compatibility_notice', 1 );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
