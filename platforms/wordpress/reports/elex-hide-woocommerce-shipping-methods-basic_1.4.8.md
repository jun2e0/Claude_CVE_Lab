# Vulnerability Scan Report — `elex-hide-woocommerce-shipping-methods-basic` v1.4.8

- Generated: 2026-08-10 11:29:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2a53f3e702ae30b1499e96f6fdc09eca9b9ca5497fdbb181125eb2e866f0de04`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/elex-hs-ajax-functions.php:7` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:elex_hs_create_rule`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax elex_hs_create_rule_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/elex-hs-ajax-functions.php:9` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:elex_hs_delete_rule`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax elex_hs_delete_rule_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          elex-hide-woocommerce-shipping-methods-basic
Version:         1.4.8
Finding:         broken_access_control via authed-ajax:elex_hs_create_rule
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_elex_hs_create_rule -> elex_hs_create_rule_callback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
