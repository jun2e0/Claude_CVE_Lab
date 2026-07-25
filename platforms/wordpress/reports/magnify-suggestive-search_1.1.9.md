# Vulnerability Scan Report — `magnify-suggestive-search` v1.1.9

- Generated: 2026-07-25 01:40:59Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `15b2da509b9bc80c07ff9884e22088b1c8690b7de6b2bc95bf05cd68014d900f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `ajax/ajax.php:214` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mnssp_autocomplete_search`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler mnssp_autocomplete_search() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['mnssp_search_bar_nonce_action'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          magnify-suggestive-search
Version:         1.1.9
Finding:         broken_access_control via unauth-ajax:mnssp_autocomplete_search
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      mnssp_autocomplete_search -> mnssp_autocomplete_search()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
