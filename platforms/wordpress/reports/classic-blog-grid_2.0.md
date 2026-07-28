# Vulnerability Scan Report — `classic-blog-grid` v2.0

- Generated: 2026-07-28 01:26:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ed52bb951a95cef42ff34d621729ab23d9d6c3bba432b1dc5826bc0085ca37b6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/clbgd-masonary-load.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:load_more_posts`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler clbgd_load_more_posts() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/clbgd-search-results.php:215` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:clbgd_search`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler clbgd_ajax_search() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          classic-blog-grid
Version:         2.0
Finding:         broken_access_control via unauth-ajax:load_more_posts
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      load_more_posts -> clbgd_load_more_posts()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
