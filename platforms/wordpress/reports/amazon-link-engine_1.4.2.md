# Vulnerability Scan Report — `amazon-link-engine` v1.4.2

- Generated: 2026-09-07 12:24:16Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f1280cae6d425975e3a723c89b774f5f73490fed94e582819d54475473918eb5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🔶 XSS — `amazon-link-engine.php:311` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=genius_ale_tsid)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `amazon-link-engine.php:314` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=genius_ale_tsid)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          amazon-link-engine
Version:         1.4.2
Finding:         xss via echo
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      Georiot.amazon.addOnClickRedirect(<?php echo $gr_use_tsid ?>, <?php print($prese
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
