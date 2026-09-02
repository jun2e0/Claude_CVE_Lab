# Vulnerability Scan Report — `woo-boleto-paghiper` v2.5.3

- Generated: 2026-09-02 06:07:39Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0cf0bdd63aea4e265299f20c9a03b26f2d40dcc02ffe479db44748d28a47fad3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/wc-paghiper-notification.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:woo_paghiper_pix_webhook`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler woocommerce_paghiper_check_ipn_response() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/wc-paghiper-notification.php:9` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:wc_gateway_paghiper`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler woocommerce_paghiper_check_ipn_response() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woo-boleto-paghiper
Version:         2.5.3
Finding:         broken_access_control via unauth-ajax:woo_paghiper_pix_webhook
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      woo_paghiper_pix_webhook -> woocommerce_paghiper_check_ipn_response()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
