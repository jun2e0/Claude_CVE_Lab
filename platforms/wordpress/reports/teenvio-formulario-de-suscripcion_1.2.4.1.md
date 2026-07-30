# Vulnerability Scan Report — `teenvio-formulario-de-suscripcion` v1.2.4.1

- Generated: 2026-07-30 01:35:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ddf93065a75df94517d7de16f59e5ec855410a585b787915d3627a67733c6e6e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `tesu-widget.php:248` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tesu_ajax_save`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler tesu_ajax_save() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['tesu_subscribe_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `tesu-widget.php:247` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tesu_ajax_save`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax tesu_ajax_save() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          teenvio-formulario-de-suscripcion
Version:         1.2.4.1
Finding:         broken_access_control via unauth-ajax:tesu_ajax_save
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      tesu_ajax_save -> tesu_ajax_save()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
