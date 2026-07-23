# Vulnerability Scan Report — `easy-wp-smtp` v2.15.0

- Generated: 2026-07-23 01:37:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `abb80b64be24dc80a01f4cfc1c214d43b8669f768b3eb9a057a6611831ae66fd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `src/Connect.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:easy_wp_smtp_connect_process`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler process() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/WooCommerceActiveLayerEducation.php:71` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easy_wp_smtp_activelayer_wc_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          easy-wp-smtp
Version:         2.15.0
Finding:         broken_access_control via unauth-ajax:easy_wp_smtp_connect_process
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      easy_wp_smtp_connect_process -> process()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
