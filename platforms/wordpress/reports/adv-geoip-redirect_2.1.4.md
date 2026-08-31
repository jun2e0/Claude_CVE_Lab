# Vulnerability Scan Report — `adv-geoip-redirect` v2.1.4

- Generated: 2026-08-31 08:51:25Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0cfe7181f2e838d8beab54047ac96183e8ec0754c627f531b0ba3acba3c4334e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |

## Findings (candidates / confirmed)

### 🔶 XSS — `admin/views/plugin-admin-display.php:113` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=redirect_rules)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `public/class-adv-geoip-redirect-public.php:115` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=active_plugins, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-adv-geoip-redirect-admin.php:449` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler dismiss_upgrade_notice is [NO-GUARD | HIGH] with guard=wp_ajax_adv_geoip_dismiss_upgrade_notice and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          adv-geoip-redirect
Version:         2.1.4
Finding:         xss via echo
Status:          axis_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      <h3 class="redirect_rules_heading" <?php echo ! empty( Adv_Geoip_Redirect::get_o
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
