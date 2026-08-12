# Vulnerability Scan Report — `stock-ticker` v3.26.2

- Generated: 2026-08-12 02:25:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0fdaa53754f94699d3f80aa984c3e374d960a560fbcaca34cdfdf6b72bcb4241`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class-wpau-stock-ticker.php:93` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:stockticker_update_quotes`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_stockticker_update_quotes() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['stock-ticker-js'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `classes/class-wpau-stock-ticker-settings.php:779` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in sanitize_options (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `classes/class-wpau-stock-ticker.php:478` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_stockticker_update_quotes is [PUBLIC | HIGH] with guard=stock-ticker-js and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          stock-ticker
Version:         3.26.2
Finding:         broken_access_control via unauth-ajax:stockticker_update_quotes
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      stockticker_update_quotes -> ajax_stockticker_update_quotes()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
