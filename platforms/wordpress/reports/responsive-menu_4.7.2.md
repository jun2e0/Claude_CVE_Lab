# Vulnerability Scan Report — `responsive-menu` v4.7.2

- Generated: 2026-07-30 10:24:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `638b810583e0af37c8d5287b11e0da6492aa5ed8c9e56a2ebbb7c656e9161d3b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ BROKEN_ACCESS_CONTROL — `v4.0.0/inc/classes/class-editor-manager.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:rmp_save_mega_menu_item`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax rmp_save_mega_menu_item() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `v4.0.0/inc/classes/class-plugin.php:58` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:rmp_upgrade_admin_notice_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax rmp_upgrade_pro_notice_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          responsive-menu
Version:         4.7.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
