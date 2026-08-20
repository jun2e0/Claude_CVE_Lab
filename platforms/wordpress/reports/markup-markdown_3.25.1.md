# Vulnerability Scan Report — `markup-markdown` v3.25.1

- Generated: 2026-08-20 12:19:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `75e71a5d08e606445c6192abd20bdd9eb8aa6d77c367b653dfdfe5b72ee3694d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `MarkupMarkdown/Addons/Released/EngineEasyMDE.php:54` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mmduser-editoptions`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_mmd_edit_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          markup-markdown
Version:         3.25.1
Finding:         broken_access_control via authed-ajax:mmduser-editoptions
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_mmduser-editoptions -> save_mmd_edit_options()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
