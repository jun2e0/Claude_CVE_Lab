# Vulnerability Scan Report — `cf7-google-analytics` v1.8.12

- Generated: 2026-08-17 06:57:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `67798ef2afa75afc2c1a67318e5d9aa4184146577185f2caedfdafd14be5e4e6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-cf7-google-analytics.php:137` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cf7_ga_dismiss_notice_180`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax cf7_ga_dismiss_notice_180() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-cf7-google-analytics.php:149` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cf7_ga_dismiss_notice_186`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax cf7_ga_dismiss_notice_186() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          cf7-google-analytics
Version:         1.8.12
Finding:         broken_access_control via authed-ajax:cf7_ga_dismiss_notice_180
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_cf7_ga_dismiss_notice_180 -> cf7_ga_dismiss_notice_180()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
