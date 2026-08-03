# Vulnerability Scan Report — `team-builder` v1.7.6

- Generated: 2026-08-03 01:24:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2375aebd6cd8a4748d0d470a7c82ee8078bf97492669db03d1408462dd5aef63`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `ink/install.php:94` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpsm_team_p_dismiss_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpsm_team_p_dismiss_review() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          team-builder
Version:         1.7.6
Finding:         broken_access_control via authed-ajax:wpsm_team_p_dismiss_review
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wpsm_team_p_dismiss_review -> wpsm_team_p_dismiss_review()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
