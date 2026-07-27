# Vulnerability Scan Report — `fooevents-calendar` v2.0.2

- Generated: 2026-07-27 06:40:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d4449a87e6168de6762cabc6597bc2435d72d9566676cf69372e731023a3caeb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `class-fooevents-calendar.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:fooevents-eventbrite-import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax import_events_from_eventbrite() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          fooevents-calendar
Version:         2.0.2
Finding:         broken_access_control via authed-ajax:fooevents-eventbrite-import
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_fooevents-eventbrite-import -> import_events_from_eventbrite()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
