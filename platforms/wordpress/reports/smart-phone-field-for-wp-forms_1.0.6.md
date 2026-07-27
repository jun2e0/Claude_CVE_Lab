# Vulnerability Scan Report — `smart-phone-field-for-wp-forms` v1.0.6

- Generated: 2026-07-27 02:49:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `48d190cd1a157a21ef1f97038e3c25e81ce401fc92913f6d1fdb92c550c6fc9e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/dashboard.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:spf_save_plugins_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax spf_save_plugins_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/dashboard.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:spf_global_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax spf_global_setting() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          smart-phone-field-for-wp-forms
Version:         1.0.6
Finding:         broken_access_control via authed-ajax:spf_save_plugins_data
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_spf_save_plugins_data -> spf_save_plugins_data()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
