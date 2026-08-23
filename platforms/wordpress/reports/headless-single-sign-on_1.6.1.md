# Vulnerability Scan Report — `headless-single-sign-on` v1.6.1

- Generated: 2026-08-23 09:46:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `84ff211e4f48993dc6a3f5143b180b4936ab5be9dfd95a80ab59168bcb2a4438`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `login.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:skip_entire_plugin_tour`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax close_welcome_modal() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          headless-single-sign-on
Version:         1.6.1
Finding:         broken_access_control via authed-ajax:skip_entire_plugin_tour
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_skip_entire_plugin_tour -> close_welcome_modal()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
