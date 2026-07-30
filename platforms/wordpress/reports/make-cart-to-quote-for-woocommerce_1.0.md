# Vulnerability Scan Report — `make-cart-to-quote-for-woocommerce` v1.0

- Generated: 2026-07-30 01:35:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ea5c4a8f3ea72bc640aa4b5888d82ba4b8f7c773631c46ccf760426b4da0f3da`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/frontend.php:65` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mctqfw_save_quote`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. unauth-ajax handler mctqfw_save_quote_email() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['mctqfw_front_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/frontend.php:64` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mctqfw_save_quote`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax mctqfw_save_quote_email() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          make-cart-to-quote-for-woocommerce
Version:         1.0
Finding:         broken_access_control via unauth-ajax:mctqfw_save_quote
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      mctqfw_save_quote -> mctqfw_save_quote_email()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
