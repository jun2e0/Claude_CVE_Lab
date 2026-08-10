# Vulnerability Scan Report — `marvy-animation-addons-for-elementor-lite` v1.7.5

- Generated: 2026-08-10 04:00:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `deed204cd79b461a9ad4c3e861d05d35180a5823405b4b839d8c9b22e74e43ba`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🔶 PHP_OBJECT_INJECTION — `admin/class-marvy-animation-addons-admin.php:205` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=iq-notice, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `admin/class-marvy-animation-addons-admin.php:229` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=key, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          marvy-animation-addons-for-elementor-lite
Version:         1.7.5
Finding:         php_object_injection via WRITER
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      set_transient('iq-notice',$get_sale_detail ,3600)  ;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
