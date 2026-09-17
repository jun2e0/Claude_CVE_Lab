# Vulnerability Scan Report — `survey-form-block` v1.0.2

- Generated: 2026-09-17 13:27:56Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `074b588f6e814fbfabdde1d1c4f47622a18682d112f57ac63bdd4f386fc110f7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/SVBAjax.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:svb_data_add`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler svb_data_add() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wp_ajax'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/SVBAjax.php:24` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler svb_data_add is [ANY-LOGGED-IN? | HIGH] with guard=wp_ajax and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/SVBAjax.php:93` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler svb_add_update_columns is [ANY-LOGGED-IN? | HIGH] with guard=wp_ajax and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          survey-form-block
Version:         1.0.2
Finding:         broken_access_control via unauth-ajax:svb_data_add
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      svb_data_add -> svb_data_add()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
