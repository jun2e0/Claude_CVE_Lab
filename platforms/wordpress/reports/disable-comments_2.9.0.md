# Vulnerability Scan Report — `disable-comments` v2.9.0

- Generated: 2026-09-13 02:48:41Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `17bc60cc872d77f36a88fa27638bb2e15774bdd15418d966559c32cbbfe3e2c5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `disable-comments.php:119` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:disable_comments_dismiss_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_review_prompt() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `disable-comments.php:3156` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler dismiss_review_prompt is [ANY-LOGGED-IN? | HIGH] with guard=disable_comments_save_settings and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          disable-comments
Version:         2.9.0
Finding:         broken_access_control via authed-ajax:disable_comments_dismiss_review
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_disable_comments_dismiss_review -> dismiss_review_prompt()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
