# Vulnerability Scan Report — `post-duplicator` v3.0.15

- Generated: 2026-08-13 05:54:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6541f2bcbacc606d164ec2dff0a0ef5d522a9623397cb90a5567335ed2794218`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🔶 PHP_OBJECT_INJECTION — `includes/install.php:52` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=mtphr_postduplicator_version_upgraded_from, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/upgrades.php:24` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=mtphr_postduplicator_version_upgraded_from, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          post-duplicator
Version:         3.0.15
Finding:         php_object_injection via WRITER
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      // 	update_option( 'mtphr_postduplicator_version_upgraded_from', $current_versio
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
