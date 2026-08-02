# Vulnerability Scan Report — `spiderblocker` v1.3.7

- Generated: 2026-08-02 07:17:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f077fe5eaf4607a6f3867a39f778fda5c036d48398eda219c66074898d08c553`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `index.php:330` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:NSB-set_list`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_list() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `index.php:331` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:NSB-reset_list`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax reset_list() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          spiderblocker
Version:         1.3.7
Finding:         broken_access_control via authed-ajax:NSB-set_list
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_NSB-set_list -> save_list()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
