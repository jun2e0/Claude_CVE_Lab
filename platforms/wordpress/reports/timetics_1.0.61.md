# Vulnerability Scan Report — `timetics` v1.0.61

- Generated: 2026-07-25 02:43:40Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `30b37d4847079884a27a8b70cccc3e1a3b46167cee43220ac6827b7fc44addd4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `core/admin/hooks.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_woocommerce_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_woocommerce_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/staffs/hooks.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:timetics_staff_onboard_skip`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax timetics_staff_onboard_skip() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          timetics
Version:         1.0.61
Finding:         broken_access_control via authed-ajax:dismiss_woocommerce_notice
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_dismiss_woocommerce_notice -> dismiss_woocommerce_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
