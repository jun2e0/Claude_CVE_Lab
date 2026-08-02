# Vulnerability Scan Report — `ns-cloner-site-copier` v4.4.9.2

- Generated: 2026-08-02 05:08:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4bbf9585d1ee0265547730f91748eb6cf8718e9a7a75829ae29eddc7c07ef39b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `class-ns-cloner-ajax.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ns_cloner_delete_schedule`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax delete_schedule() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `class-ns-cloner-ajax.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ns_cloner_delete_options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax delete_options() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ns-cloner-site-copier
Version:         4.4.9.2
Finding:         broken_access_control via authed-ajax:ns_cloner_delete_schedule
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_ns_cloner_delete_schedule -> delete_schedule()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
