# Vulnerability Scan Report — `iyzico-woocommerce` v3.5.28

- Generated: 2026-08-11 01:58:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d3e8937050cf435a880686e0d87e975c0f4118ce7a08cb89c21d5f9b5efa1a0e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Common/Hooks/PublicHooks.php:49` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:iyzico_iframe_loaded`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler handleIframeLoaded() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['iyzico_iframe_loaded'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Common/Hooks/PublicHooks.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:iyzico_iframe_loaded`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handleIframeLoaded() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Common/Helpers/WebhookHelper.php:29` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=iyzicoWebhookUrlKey, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          iyzico-woocommerce
Version:         3.5.28
Finding:         broken_access_control via unauth-ajax:iyzico_iframe_loaded
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      iyzico_iframe_loaded -> handleIframeLoaded()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
