# Vulnerability Scan Report — `forget-about-shortcode-buttons` v2.1.3

- Generated: 2026-08-04 00:52:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1e39d4535f041cacab7c64eaf49ec3d5bbbfade301a8d775b490aa526aa68e5a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-forget-about-shortcode-buttons-admin.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:fasc_buttons`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax fasc_buttons() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          forget-about-shortcode-buttons
Version:         2.1.3
Finding:         broken_access_control via authed-ajax:fasc_buttons
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_fasc_buttons -> fasc_buttons()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
