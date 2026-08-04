# Vulnerability Scan Report — `image-hover-effects-addon-for-elementor` v1.4.5

- Generated: 2026-08-04 00:52:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ec29306569352ea599e029eb2c1aaebc13fe189ae20403c4a9941c779e5a104a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `image-hover-effects-addon-for-elementor.php:108` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eihe_top_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax eihe_top_notice_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          image-hover-effects-addon-for-elementor
Version:         1.4.5
Finding:         broken_access_control via authed-ajax:eihe_top_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_eihe_top_notice -> eihe_top_notice_dismiss()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
