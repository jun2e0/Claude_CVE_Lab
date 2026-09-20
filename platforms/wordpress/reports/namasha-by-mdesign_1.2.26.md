# Vulnerability Scan Report — `namasha-by-mdesign` v1.2.26

- Generated: 2026-09-20 00:46:16Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5d9214cb91269d5b495396790a9ad2ca698e3f0f2908b8f53955037cc1f3bd45`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/admin-ajax.php:53` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:namashabymdz_emptyOptions_AjaxConf`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax namashabymdz_emptyOptions_AjaxConf() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/admin-ajax.php:74` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:namashabymdz_nightMode_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax namashabymdz_nightMode_ajax() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          namasha-by-mdesign
Version:         1.2.26
Finding:         broken_access_control via authed-ajax:namashabymdz_emptyOptions_AjaxConf
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_namashabymdz_emptyOptions_AjaxConf -> namashabymdz_emptyOptions_AjaxConf
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
