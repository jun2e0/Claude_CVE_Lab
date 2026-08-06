# Vulnerability Scan Report — `woo-payment-gateway-paysera` v3.12.1

- Generated: 2026-08-06 01:18:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `137767e8c10483f4f867f980db62294cfe9860841d3d8a8c48291266edfa9d0e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `src/PayseraInit.php:102` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_paysera_plugin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax payseraDeliveryPluginNoticeDismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Entity/class-paysera-payment-gateway.php:73` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:wc_gateway_paysera`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler processCallbackRequest() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `vendor-scoped/guzzlehttp/guzzle/src/Middleware.php:166` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in log (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `vendor-scoped/guzzlehttp/psr7/src/Utils.php:249` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in streamFor (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `src/PayseraInit.php:180` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler payseraDeliveryPluginNoticeDismiss is [ANY-LOGGED-IN? | HIGH] with guard=paysera_admin_nonce and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woo-payment-gateway-paysera
Version:         3.12.1
Finding:         broken_access_control via authed-ajax:dismiss_paysera_plugin_notice
Status:          authz_review
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_dismiss_paysera_plugin_notice -> payseraDeliveryPluginNoticeDismiss()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
