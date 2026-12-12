# Vulnerability Scan Report — `wp-post-views` v1.23.6

- Generated: 2026-12-12 11:20:16Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6a3b8ce4ef9d1d23f6045463765f1a39e2f22b09e5aee36e5756c3dce1a9cc73`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/counter.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wppv_counter`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_functions() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wp-post-view-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-post-views
Version:         1.23.6
Finding:         broken_access_control via unauth-ajax:wppv_counter
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wppv_counter -> ajax_functions()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
