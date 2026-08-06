# Vulnerability Scan Report — `buy-now-woo` v1.1.3

- Generated: 2026-08-06 01:04:11Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `bf4f649926a634284786e400cd78e3c2096f282e5c5b9da3995858d182baa2cc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🔶 PHP_OBJECT_INJECTION — `includes/class-plugin-suggest.php:86` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=cdx-wpgs-plugin-info-, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/usage-tracking/License.php:187` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler refresh_license_api is [NO-GUARD | CRITICAL] with guard=wp_ajax_appsero_refresh_license_ and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          buy-now-woo
Version:         1.1.3
Finding:         php_object_injection via WRITER
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      set_transient( 'cdx-wpgs-plugin-info-' . $plugin_slug, $plugin_info, DAY_IN_SECO
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
