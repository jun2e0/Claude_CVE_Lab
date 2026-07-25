# Vulnerability Scan Report — `wp-server-stats` v1.9.1

- Generated: 2026-07-25 05:14:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `77fa3df7e20dbf8babbde755cd2789672d5b0b7928b84e61bb77db02ea4b0caa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `wp-server-stats.php:53` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:handle_wpss_donate_notice`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler handle_wpss_donate_notice() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpss_wn_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-server-stats.php:52` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:handle_wpss_donate_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_wpss_donate_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-server-stats
Version:         1.9.1
Finding:         broken_access_control via unauth-ajax:handle_wpss_donate_notice
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      handle_wpss_donate_notice -> handle_wpss_donate_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
