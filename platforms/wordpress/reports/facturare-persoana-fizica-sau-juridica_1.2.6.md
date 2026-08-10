# Vulnerability Scan Report — `facturare-persoana-fizica-sau-juridica` v1.2.6

- Generated: 2026-08-10 00:37:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `546859713876c53e20ae6d4f5de061e80a131e409445d8f83c250c2e59db114f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-facturare-review.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woo_facturare_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          facturare-persoana-fizica-sau-juridica
Version:         1.2.6
Finding:         broken_access_control via authed-ajax:woo_facturare_review
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_woo_facturare_review -> ajax()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
