# Vulnerability Scan Report — `wordpress-2-step-verification` v2.6.4

- Generated: 2026-09-02 04:07:53Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1c1c711bda9e75843e19697dd8bfa4da040f9f91be58a9e43717f5b222eca1c1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🧭 sweep_review | 1 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `includes/Wp2sv_Setup.php:62` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `read-only`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:READ-ONLY+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler setupData is [NO-GUARD | READ-ONLY+SENSITIVE] with guard=wp_ajax_wp2sv_setup_data and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/Wp2sv_Setup.php:174` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `read-only`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:READ-ONLY+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax is [PUBLIC | READ-ONLY+SENSITIVE] with guard=wp2sv and no capability check

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\Wp2sv_Setup.php:62` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_wp2sv_setup_data -> setupData`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. engine8 sweep: entry point wp_ajax_wp2sv_setup_data reaches setupData() with NO authorization guard, and that path touches getData() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wordpress-2-step-verification
Version:         2.6.4
Finding:         broken_access_control via read-only
Status:          axis_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
