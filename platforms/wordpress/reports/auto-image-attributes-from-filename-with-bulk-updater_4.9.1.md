# Vulnerability Scan Report — `auto-image-attributes-from-filename-with-bulk-updater` v4.9.1

- Generated: 2026-07-24 14:13:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2cec7365634fbc31c56f39827f2658d961a8a2aacc6aa5ac91adad6eb7cec3f2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 3 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/do.php:140` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:iaff_rename_old_image`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax iaff_rename_old_image() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/do.php:216` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:iaff_reset_bulk_updater_counter`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax iaff_reset_bulk_updater_counter() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/do.php:302` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:iaff_bulk_updater_skip_image`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax iaff_bulk_updater_skip_image() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          auto-image-attributes-from-filename-with-bulk-updater
Version:         4.9.1
Finding:         broken_access_control via authed-ajax:iaff_rename_old_image
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_iaff_rename_old_image -> iaff_rename_old_image()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
