# Vulnerability Scan Report — `sendpulse-email-marketing-newsletter` v2.2.5

- Generated: 2026-07-25 02:24:42Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `8c02c866be407b66e100afe5b26d11db3bc327fc948ef77eebc71245b9bdf93c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `sendpulse-newsletter.php:118` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_sp_emp_file_storage_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax sendpulse_email_marketing_newsletter_dismiss_file_storage_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sendpulse-newsletter.php:133` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_sp_emp_session_storage_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax sendpulse_email_marketing_newsletter_dismiss_session_storage_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          sendpulse-email-marketing-newsletter
Version:         2.2.5
Finding:         broken_access_control via authed-ajax:dismiss_sp_emp_file_storage_notice
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_dismiss_sp_emp_file_storage_notice -> sendpulse_email_marketing_newslett
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
