# Vulnerability Scan Report — `subscribers-com` v1.7.5

- Generated: 2026-08-18 00:40:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `aa0ebcf1881d30334406dc7b66956f6138e80147d555d431417b423e6417136f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `subscribers.php:189` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=subscribers_hash)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          subscribers-com
Version:         1.7.5
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo str_replace('SUBSCRIBER_ID', $subscribers_hash, $subscribers_embed_script);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
