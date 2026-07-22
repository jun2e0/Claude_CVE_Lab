# Vulnerability Scan Report — `two-factor-2fa-via-email` v1.9.9

- Generated: 2026-07-22 07:13:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bf53785e1910b7b450043b4fc85d3820ce4d3fe2db383b26423cbd50b5c4ba06`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `ss88-two-factor-via-email.php:58` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:SS88_2FAVE_DISMISS_NOTICE`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          two-factor-2fa-via-email
Version:         1.9.9
Finding:         broken_access_control via authed-ajax:SS88_2FAVE_DISMISS_NOTICE
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_SS88_2FAVE_DISMISS_NOTICE -> ajax_dismiss_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
