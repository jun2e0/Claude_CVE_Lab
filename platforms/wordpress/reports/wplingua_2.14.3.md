# Vulnerability Scan Report — `wplingua` v2.14.3

- Generated: 2026-07-27 09:57:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1f11922d38d7141689ef28625255553a1d7e6aa50428450999fcdd6f9c3d5a71`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `wplingua.php:246` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wplng_ajax_heartbeat`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler wplng_ajax_heartbeat() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wplingua.php:245` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wplng_ajax_heartbeat`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wplng_ajax_heartbeat() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wplingua
Version:         2.14.3
Finding:         broken_access_control via unauth-ajax:wplng_ajax_heartbeat
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wplng_ajax_heartbeat -> wplng_ajax_heartbeat()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
