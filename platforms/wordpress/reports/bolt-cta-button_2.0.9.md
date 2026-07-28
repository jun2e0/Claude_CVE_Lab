# Vulnerability Scan Report — `bolt-cta-button` v2.0.9

- Generated: 2026-07-28 11:23:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `759214fafdef7fe427a34a983f16fbc156acb10ea9343c8612b4ad2935e0185a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `bolt-cta-button.php:266` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:cncb_track_click`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler cncb_ajax_track_click() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['cncb_click_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `bolt-cta-button.php:265` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cncb_track_click`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax cncb_ajax_track_click() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          bolt-cta-button
Version:         2.0.9
Finding:         broken_access_control via unauth-ajax:cncb_track_click
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      cncb_track_click -> cncb_ajax_track_click()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
