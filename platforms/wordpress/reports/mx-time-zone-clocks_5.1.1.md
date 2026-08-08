# Vulnerability Scan Report — `mx-time-zone-clocks` v5.1.1

- Generated: 2026-08-08 05:48:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ae8a5cbb12a1ac6b6b264f25959d16366c57cdf7fc058a992496858a85abed80`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |

## Findings (candidates / confirmed)

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/classes/update-clock-optons.php:24` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=mxmtzc_time_zone_default_options, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/admin/classes/admin-notices.php:24` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_olena_theme_notice_viewed is [NO-GUARD | HIGH] with guard=wp_ajax_olena_theme_notice_viewed and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/admin/classes/admin-notices.php:30` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_how_it_works_notice_viewed is [NO-GUARD | HIGH] with guard=wp_ajax_mx-timezone-clocks_how_it_works_notice_viewed and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          mx-time-zone-clocks
Version:         5.1.1
Finding:         php_object_injection via WRITER
Status:          axis_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      // 	update_option( 'mxmtzc_time_zone_default_options', $time_zone_default_option
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
