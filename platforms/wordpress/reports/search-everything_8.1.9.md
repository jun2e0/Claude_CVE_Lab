# Vulnerability Scan Report — `search-everything` v8.1.9

- Generated: 2026-08-12 04:12:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fe277ada1755036ef54712aa731623f1b54e4475751f2402dc243077eb8f4178`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 RCE — `config.php:98` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from STORED(2nd-order) in se_upgrade - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          search-everything
Version:         8.1.9
Finding:         rce via callable injection
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      call_user_func('se_migrate_' . str_replace('.', '_', $version));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
