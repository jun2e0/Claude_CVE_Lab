# Vulnerability Scan Report — `lm-certificate-publisher` v1.0.0

- Generated: 2026-07-29 23:59:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cee4800520fd8e93b1a1e226d9ab4180500407bf3b477506ebc1a56959fb0c17`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `lm-certificate-publisher.php:430` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:lmcp_ajax_search`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler lmcp_ajax_search() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['lmcp_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          lm-certificate-publisher
Version:         1.0.0
Finding:         broken_access_control via unauth-ajax:lmcp_ajax_search
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      lmcp_ajax_search -> lmcp_ajax_search()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
