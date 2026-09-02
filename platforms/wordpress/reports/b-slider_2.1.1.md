# Vulnerability Scan Report — `b-slider` v2.1.1

- Generated: 2026-09-02 22:37:08Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `002ad947b7a2a61b25ee858fd01b48799c6e026e47d7685265b89720224c297f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/PostsAjax.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:bsbPosts`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler bsbPosts() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          b-slider
Version:         2.1.1
Finding:         broken_access_control via unauth-ajax:bsbPosts
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      bsbPosts -> bsbPosts()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
