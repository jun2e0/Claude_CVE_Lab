# Vulnerability Scan Report — `all-in-one-schemaorg-rich-snippets` v1.7.8

- Generated: 2026-07-24 08:11:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d65ab651b38b1bcafd378af2bc2d9558a12f6e096e58b1110f3446205a892959`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `functions.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:bsf_update_rating`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler bsf_update_rating() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['bsf_rating'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `functions.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bsf_update_rating`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax bsf_update_rating() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          all-in-one-schemaorg-rich-snippets
Version:         1.7.8
Finding:         broken_access_control via unauth-ajax:bsf_update_rating
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      bsf_update_rating -> bsf_update_rating()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
