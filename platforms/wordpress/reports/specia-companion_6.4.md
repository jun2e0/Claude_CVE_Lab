# Vulnerability Scan Report — `specia-companion` v6.4

- Generated: 2026-09-02 01:13:51Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7bb3913066f82e029bf7163431bc8749911f2b37513bc45cf1307bac9caa99e0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `specia-companion.php:176` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `privilege / auth / code`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler activate_theme is [ANY-LOGGED-IN? | CRITICAL] with guard=my-special-string and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          specia-companion
Version:         6.4
Finding:         broken_access_control via privilege / auth / code
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      switch_theme(  $specia_current_theme );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
