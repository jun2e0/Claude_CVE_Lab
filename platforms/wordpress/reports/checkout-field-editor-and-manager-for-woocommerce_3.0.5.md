# Vulnerability Scan Report — `checkout-field-editor-and-manager-for-woocommerce` v3.0.5

- Generated: 2026-07-24 07:19:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dbd10de09ed44963ce77cf543fc163412d42947983e710ef210ddf3e34c3b6dd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-awcfe-backend.php:112` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:awcfe_rating`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler awcfe_rating() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-awcfe-backend.php:113` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:awcfe_rating`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax awcfe_rating() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          checkout-field-editor-and-manager-for-woocommerce
Version:         3.0.5
Finding:         broken_access_control via unauth-ajax:awcfe_rating
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      awcfe_rating -> awcfe_rating()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
