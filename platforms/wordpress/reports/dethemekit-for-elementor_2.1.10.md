# Vulnerability Scan Report — `dethemekit-for-elementor` v2.1.10

- Generated: 2026-08-12 02:57:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `374595259ec97c9f426d1734dcfb58b67d528b6beb57240cad0064e7402c840c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟣 authz_review | 5 |
| 🟣 authz_review | 5 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/de_loop/ajax-pagination.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ecsload`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler get_document_data() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/admin-notices.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pa_dismiss_admin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_admin_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/version-control.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pa_beta_save_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax pa_beta_save_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/settings/maps.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pa_maps_save_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax pa_save_maps_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/settings/modules-setting.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pa_save_admin_addons_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax pa_save_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/de-product-tab-slide.php:1546` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/de-product-tab-slide.php:1679` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=color)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          dethemekit-for-elementor
Version:         2.1.10
Finding:         broken_access_control via unauth-ajax:ecsload
Status:          authz_review
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      ecsload -> get_document_data()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
