# Vulnerability Scan Report — `random-content` v1.6.5

- Generated: 2026-08-20 23:56:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `378eaf8e3da0c140aaca06364e5132aa9050828d871c989930aaf9539b17518d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 RCE — `class-random-content.php:292` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from STORED(2nd-order) in get_random_content - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          random-content
Version:         1.6.5
Finding:         rce via callable injection
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $random_ids = array_map(function($key) use ($all_post_ids) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
