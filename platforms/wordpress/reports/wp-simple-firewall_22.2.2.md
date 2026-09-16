# Vulnerability Scan Report — `wp-simple-firewall` v22.2.2

- Generated: 2026-09-16 09:45:21Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4fef09d1ae80466c0de265fe57f155eb9ee88b6f02ac5d7a92539f6aab0e30cd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 PHP_OBJECT_INJECTION — `src/Tables/DataTables/LoadData/BaseBuildTableData.php:77` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-simple-firewall
Version:         22.2.2
Finding:         php_object_injection via WRITER
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      set_transient( $key, $count, self::TOTAL_COUNT_CACHE_TTL );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
