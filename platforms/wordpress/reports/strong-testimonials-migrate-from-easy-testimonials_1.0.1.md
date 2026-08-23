# Vulnerability Scan Report — `strong-testimonials-migrate-from-easy-testimonials` v1.0.1

- Generated: 2026-08-23 07:57:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0b290138aff5cff8644be23f7a67ac820393cb824dc128afdc87fff3f103d514`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-st-et-migrator.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpmtst-dismiss-plugin-missing-notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-st-et-settings.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpmtst_import_from_easy_testimonials`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax import_et_testimonials() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-st-et-settings.php:162` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler import_et_testimonials is [ANY-LOGGED-IN? | HIGH] with guard=wpmtst_migrate_from_easy_testimonials and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          strong-testimonials-migrate-from-easy-testimonials
Version:         1.0.1
Finding:         broken_access_control via authed-ajax:wpmtst-dismiss-plugin-missing-notice
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wpmtst-dismiss-plugin-missing-notice -> ajax()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
