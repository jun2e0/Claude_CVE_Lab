# Vulnerability Scan Report — `gdpr-data-request-form` v1.7

- Generated: 2026-08-06 04:44:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6ebadb42d9dfef73eda7a3186783742ea611960d17075456a0a6697aec1d4df6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 4 |
| 🟣 authz_review | 4 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `data-request.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:gdrf_data_request`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler gdrf_data_request() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['gdrf_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `data-request.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gdrf_data_request`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax gdrf_data_request() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/data-request.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:gdrf_data_request`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler gdrf_data_request() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['gdrf_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/data-request.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gdrf_data_request`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax gdrf_data_request() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          gdpr-data-request-form
Version:         1.7
Finding:         broken_access_control via unauth-ajax:gdrf_data_request
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      gdrf_data_request -> gdrf_data_request()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
