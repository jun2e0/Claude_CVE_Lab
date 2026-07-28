# Vulnerability Scan Report — `classic-visual-editor-options` v1.0.5

- Generated: 2026-07-28 05:18:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `79db92e2e39f72906e998f041ca673c78f4026cbc422d672e71ab6cc14110278`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `classic-visual-editor-options.php:103` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cveo_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax cveo_dismiss_notice_callback() writes state with no capability/ownership check (guards=['logged_in']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          classic-visual-editor-options
Version:         1.0.5
Finding:         broken_access_control via authed-ajax:cveo_dismiss_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_cveo_dismiss_notice -> cveo_dismiss_notice_callback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
