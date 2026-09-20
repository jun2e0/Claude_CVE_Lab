# Vulnerability Scan Report — `google-video-sitemap-feed-with-multisite-support` v3.0.0

- Generated: 2026-09-20 00:46:29Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b7553201fdd7c41b419966d87d12d7669af86003c39d804e618c6caf8c8e2d5d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/clases/xml.php:386` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/funciones-apg.php:114` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=apg_video_sitemap_plugin, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          google-video-sitemap-feed-with-multisite-support
Version:         3.0.0
Finding:         php_object_injection via WRITER
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      set_transient( $clave, $respuesta, is_wp_error( $respuesta ) ? HOUR_IN_SECONDS :
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
