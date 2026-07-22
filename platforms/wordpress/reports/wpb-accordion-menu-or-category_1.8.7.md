# Vulnerability Scan Report — `wpb-accordion-menu-or-category` v1.8.7

- Generated: 2026-07-22 10:21:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ffc41394dcba435ed4b856ec4cefaf25c0829474f332e18138ab48536ee707d7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 4 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class.admin-page.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpb-fire-duplicate-shortcode`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax duplicate_shortcode() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class.admin-page.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpb-fire-delete-shortcode`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax delete_shortcode() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class.admin-page.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpb-fire-add-shortcode`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax add_shortcode() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class.admin-page.php:43` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpb_am_fire_save_shortcode`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_shortcodes_meta() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wpb-accordion-menu-or-category
Version:         1.8.7
Finding:         broken_access_control via authed-ajax:wpb-fire-duplicate-shortcode
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wpb-fire-duplicate-shortcode -> duplicate_shortcode()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
