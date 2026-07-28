# Vulnerability Scan Report — `wishsuite` v1.5.6

- Generated: 2026-07-28 04:46:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `162287abdd854da49b113cb993909ff6da1385e5c8db6fb2bdec331eaf854bd7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/Ajax.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wishsuite_quick_variation_form`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler variation_form_html() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wishsuite_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wishsuite
Version:         1.5.6
Finding:         broken_access_control via unauth-ajax:wishsuite_quick_variation_form
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wishsuite_quick_variation_form -> variation_form_html()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
