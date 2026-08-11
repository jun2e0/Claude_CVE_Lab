# Vulnerability Scan Report — `superb-tables` v1.2.0

- Generated: 2026-08-11 05:21:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `11a5e28ecd9d684f0a27db4622597e86c764a0eaaed7bb49cfa74687dbfe998a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `admin_notification/src/Dismiss.php:159` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_maybe_dismiss_notice is [ANY-LOGGED-IN? | HIGH] with guard=wptrt_dismiss_notice_ and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `recommender/recommender.php:277` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler MaybeDismissNotice is [ANY-LOGGED-IN? | HIGH] with guard=spbrec_dismiss_notice and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          superb-tables
Version:         1.2.0
Finding:         broken_access_control via content / user write
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      update_user_meta(get_current_user_id(), "{$this->prefix}_{$this->id}", true);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
