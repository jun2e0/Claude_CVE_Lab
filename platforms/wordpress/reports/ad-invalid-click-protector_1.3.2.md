# Vulnerability Scan Report — `ad-invalid-click-protector` v1.3.2

- Generated: 2026-07-25 05:56:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d2f7831a8fe1bf21bbf50c2bfc13dcfc4c5724d31969704eacb6f9d70a99046b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `adsense-invalid-click-protector.php:83` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:process_data`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler process_data() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['aicp_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `adsense-invalid-click-protector.php:82` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:process_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax process_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ad-invalid-click-protector
Version:         1.3.2
Finding:         broken_access_control via unauth-ajax:process_data
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      process_data -> process_data()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
