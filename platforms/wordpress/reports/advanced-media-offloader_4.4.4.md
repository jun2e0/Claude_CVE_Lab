# Vulnerability Scan Report — `advanced-media-offloader` v4.4.4

- Generated: 2026-07-20 15:35:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3e958ca58ea134d279377d1ff8474644ad626a2189f30e0180049c092074a1b7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Admin/GeneralSettings.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:advmo_test_connection`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax check_connection_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          advanced-media-offloader
Version:         4.4.4
Finding:         broken_access_control via authed-ajax:advmo_test_connection
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_advmo_test_connection -> check_connection_ajax()
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
