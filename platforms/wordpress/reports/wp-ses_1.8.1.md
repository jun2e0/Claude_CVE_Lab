# Vulnerability Scan Report — `wp-ses` v1.8.1

- Generated: 2026-07-29 03:56:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3780130c7b5bb22a1f21cb61dc5b778235527ca9be788993cf230ec173e06186`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Queue/Email-Queue.php:66` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wposes_trigger_queue`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler maybe_process_queue() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wposes_trigger_queue'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-ses
Version:         1.8.1
Finding:         broken_access_control via unauth-ajax:wposes_trigger_queue
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wposes_trigger_queue -> maybe_process_queue()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
