# Vulnerability Scan Report — `bugherd` v1.0.20

- Generated: 2026-08-11 00:24:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7d32b1634923031208a5ca48f688a6451a71f84fb96d77822194a13226d6c146`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `includes/scripts.php:61` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=bugherd_project_key)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          bugherd
Version:         1.0.20
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo bugherd_get_the_script( $project_key );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
