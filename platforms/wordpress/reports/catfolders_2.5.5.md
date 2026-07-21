# Vulnerability Scan Report — `catfolders` v2.5.5

- Generated: 2026-07-20 16:35:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ba0701c84806619ced25c9b0f7a00d07460457bb0f5f4fd02dd2c0a20153cb46`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Backend/Notices.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:catf_first_folder`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax first_folder_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Internals/Users/FolderUser.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:catf_run_merge`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax run_merge() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          catfolders
Version:         2.5.5
Finding:         broken_access_control via authed-ajax:catf_first_folder
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_catf_first_folder -> first_folder_notice()
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
