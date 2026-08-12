# Vulnerability Scan Report — `styler-for-wpforms` v3.8

- Generated: 2026-08-12 02:24:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `53590043b3941d0d77a25b7c96d1d364d09848594545c180ed2bad548f37119a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 3 |
| 🟣 authz_review | 3 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-sfwf-wpforms-styler-fetch.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sfwf_save_styler_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax sfwf_save_styler_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-sfwf-wpforms-styler-fetch.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sfwf_delete_forms_styles`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax sfwf_delete_forms_styles() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-sfwf-wpforms-styler-fetch.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sfwf_save_ultimate_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax sfwf_save_ultimate_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `helpers/utils/class-sfwf-review.php:51` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_handler is [ANY-LOGGED-IN? | HIGH] with guard=sfwf_review_action and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          styler-for-wpforms
Version:         3.8
Finding:         broken_access_control via authed-ajax:sfwf_save_styler_settings
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_sfwf_save_styler_settings -> sfwf_save_styler_settings()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
