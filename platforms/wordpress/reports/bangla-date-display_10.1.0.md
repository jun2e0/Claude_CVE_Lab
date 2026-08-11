# Vulnerability Scan Report — `bangla-date-display` v10.1.0

- Generated: 2026-08-11 07:12:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `018075433a9d5d418be9656654ad65a8a2fb0b4c32ca20ee410ffc4db412d527`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `ajax-archive-calendar.php:129` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:cal_get_post_days`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler cal_widget_get_post_days() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['cal_widget_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          bangla-date-display
Version:         10.1.0
Finding:         broken_access_control via unauth-ajax:cal_get_post_days
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      cal_get_post_days -> cal_widget_get_post_days()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
