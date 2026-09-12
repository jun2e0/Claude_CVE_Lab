# Vulnerability Scan Report — `cleverreach` v2.3.5

- Generated: 2026-09-07 14:29:53Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `17c79a7252f190de33b7bcd525be6813ead8dfb16518652405c7d5f44880537e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 PHP_OBJECT_INJECTION — `database/Migrations/migration.v.2.3.0.php:72` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=widget_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          cleverreach
Version:         2.3.5
Finding:         php_object_injection via WRITER
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_option( 'widget_' . CleverReach_Widget::CLEVERREACH_WIDGET_ID, $widget_se
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
