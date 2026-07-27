# Vulnerability Scan Report — `image-hover-effects-ultimate` v9.11.7

- Generated: 2026-07-27 04:38:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f1aab6d9ea50b9898b1c213e5b040022d2379093c75633f85fdce01e219dd2f6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Support_Reviews.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:oxi_image_admin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax ajax_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          image-hover-effects-ultimate
Version:         9.11.7
Finding:         broken_access_control via authed-ajax:oxi_image_admin_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_oxi_image_admin_notice -> ajax_action()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
