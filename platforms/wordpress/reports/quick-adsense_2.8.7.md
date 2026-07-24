# Vulnerability Scan Report — `quick-adsense` v2.8.7

- Generated: 2026-07-24 04:44:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c34341ed4af2f6b9a24f0ac07a61481802c06add7926c9127c1336fd5e49f479`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/content.php:645` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:quick_adsense_onpost_ad_click`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler quick_adsense_onpost_ad_click() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['quick-adsense-stats'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/content.php:644` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:quick_adsense_onpost_ad_click`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax quick_adsense_onpost_ad_click() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          quick-adsense
Version:         2.8.7
Finding:         broken_access_control via unauth-ajax:quick_adsense_onpost_ad_click
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      quick_adsense_onpost_ad_click -> quick_adsense_onpost_ad_click()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
