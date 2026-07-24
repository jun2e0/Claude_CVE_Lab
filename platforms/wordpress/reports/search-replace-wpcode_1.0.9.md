# Vulnerability Scan Report — `search-replace-wpcode` v1.0.9

- Generated: 2026-07-24 08:09:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dd5a3d7256bb30b09f02bf0ff51ceba1d53872fd838e50d48512a7fe9ff4e340`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/lite/admin/class-wsrw-connect.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wsrw_connect_process`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler process() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          search-replace-wpcode
Version:         1.0.9
Finding:         broken_access_control via unauth-ajax:wsrw_connect_process
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wsrw_connect_process -> process()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
