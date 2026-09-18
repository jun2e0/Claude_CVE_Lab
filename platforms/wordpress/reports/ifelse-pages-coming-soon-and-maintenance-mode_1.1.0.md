# Vulnerability Scan Report — `ifelse-pages-coming-soon-and-maintenance-mode` v1.1.0

- Generated: 2026-09-18 06:17:42Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `601e5064ba6a5432196790ac8b0bb18c95a8ccc4f3b8fc9b983b622f08ead66a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `ifelse-pages-coming-soon-and-maintenance-mode.php:303` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ifelsepages_auto_disable`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler ifelsepages_ajax_auto_disable() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['ifelsepages_auto_disable'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ifelse-pages-coming-soon-and-maintenance-mode.php:304` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ifelsepages_auto_disable`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax ifelsepages_ajax_auto_disable() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ifelse-pages-coming-soon-and-maintenance-mode
Version:         1.1.0
Finding:         broken_access_control via unauth-ajax:ifelsepages_auto_disable
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      ifelsepages_auto_disable -> ifelsepages_ajax_auto_disable()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
