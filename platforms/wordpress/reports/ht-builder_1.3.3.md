# Vulnerability Scan Report — `ht-builder` v1.3.3

- Generated: 2026-07-27 11:45:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7faa0ebf9b3544687b1e456f3c2c849396a6cae7c89df948eab7977dee1d91ba`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/template-library.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:htbuilder_ajax_request`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler templates_ajax_request() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['tm_lib_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/template-library.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:htbuilder_ajax_request`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax templates_ajax_request() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ht-builder
Version:         1.3.3
Finding:         broken_access_control via unauth-ajax:htbuilder_ajax_request
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      htbuilder_ajax_request -> templates_ajax_request()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
