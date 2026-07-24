# Vulnerability Scan Report — `feeds-for-tiktok` v1.6.1

- Generated: 2026-07-24 11:06:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3885fab3acfce53cb404d8e060473b6d7a4026734d11650d18fef13fff6c6057`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Common/Services/PluginUpgraderService.php:68` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sbtt_run_one_click_upgrade`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler install_upgrade() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          feeds-for-tiktok
Version:         1.6.1
Finding:         broken_access_control via unauth-ajax:sbtt_run_one_click_upgrade
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      sbtt_run_one_click_upgrade -> install_upgrade()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
