# Vulnerability Scan Report — `pwa` v0.8.2

- Generated: 2026-08-03 02:59:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9b963b3b545623679003152ecd8a7556557971563db1548e221277cff7d991b7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `wp-includes/default-filters.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wp_service_worker`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler wp_ajax_wp_service_worker() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          pwa
Version:         0.8.2
Finding:         broken_access_control via unauth-ajax:wp_service_worker
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_service_worker -> wp_ajax_wp_service_worker()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
