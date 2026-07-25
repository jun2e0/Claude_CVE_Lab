# Vulnerability Scan Report — `responsive-block-editor-addons` v2.2.7

- Generated: 2026-07-25 13:49:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d6e5cb52c78c4846821ea1e95c742b5d1a4fe5706e640d04c62be8efe0177dc6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-responsive-block-editor-addons.php:215` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rbea_sync_library`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax rbea_sync_library() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/layout/class-rbea-block-templates.php:53` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rbea_block_templates_import_block`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax import_block() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          responsive-block-editor-addons
Version:         2.2.7
Finding:         broken_access_control via authed-ajax:rbea_sync_library
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_rbea_sync_library -> rbea_sync_library()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
