# Vulnerability Scan Report — `th-product-compare` v1.4.1

- Generated: 2026-07-25 12:26:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0c836c8229dd074eff28b8ad994720d54feef38e0d51b4e0ca161d7f7fc486ba`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/back/init.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tpcp_filter_product`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler filter_product() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/back/init.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tpcp_compare_reset_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax reset() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          th-product-compare
Version:         1.4.1
Finding:         broken_access_control via unauth-ajax:tpcp_filter_product
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      tpcp_filter_product -> filter_product()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
