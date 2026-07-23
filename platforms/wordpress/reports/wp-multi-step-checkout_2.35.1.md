# Vulnerability Scan Report — `wp-multi-step-checkout` v2.35.1

- Generated: 2026-07-23 04:35:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f571f66e538f95bf6b7e605db0c1e72c303a039d1e4e4361aee03eb8e7b82535`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/frm/warnings.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sk_dismiss_warning`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax notice_dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-multi-step-checkout
Version:         2.35.1
Finding:         broken_access_control via authed-ajax:sk_dismiss_warning
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_sk_dismiss_warning -> notice_dismiss()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
