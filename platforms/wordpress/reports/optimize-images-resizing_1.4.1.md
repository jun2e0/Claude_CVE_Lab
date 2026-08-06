# Vulnerability Scan Report — `optimize-images-resizing` v1.4.1

- Generated: 2026-08-06 00:31:02Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `95d897294e60e7819e6e6f52581f8e9b5c1b579a749e7db399f30ae35ad9be4f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-remove-image-sizes.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:oir_remove_image_sizes`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax remove_image_sizes() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/class-remove-image-sizes.php:127` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler remove_image_sizes is [ANY-LOGGED-IN? | HIGH] with guard=oir-nonce and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          optimize-images-resizing
Version:         1.4.1
Finding:         broken_access_control via authed-ajax:oir_remove_image_sizes
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_oir_remove_image_sizes -> remove_image_sizes()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
