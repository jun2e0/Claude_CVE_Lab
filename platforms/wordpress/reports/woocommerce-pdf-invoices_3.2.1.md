# Vulnerability Scan Report — `woocommerce-pdf-invoices` v3.2.1

- Generated: 2026-08-12 01:53:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b16a183e45f238f9f2fbf2bea833b9be66c4602f161bdf4a4568ccb8e41c2207`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🔶 XSS — `includes/templates/packing-slip/simple/minimal/body.php:77` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=bewpi_color_theme)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/class-admin-notices.php:115` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woocommerce-pdf-invoices
Version:         3.2.1
Finding:         xss via echo
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <tr class="heading" bgcolor="<?php echo sanitize_hex_color($color); ?>;">
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
