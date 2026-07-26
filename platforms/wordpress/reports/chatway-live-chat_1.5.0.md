# Vulnerability Scan Report — `chatway-live-chat` v1.5.0

- Generated: 2026-07-26 08:34:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `aedcc6babef307d5cb6ff67de57e07a3fdac0d9cb402a3c8e22f444be0ab94c5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `app/Front.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sync_chatway_data`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler check_for_conversation() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['chatway_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          chatway-live-chat
Version:         1.5.0
Finding:         broken_access_control via unauth-ajax:sync_chatway_data
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      sync_chatway_data -> check_for_conversation()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
