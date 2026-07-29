# Vulnerability Scan Report — `display-posts-shortcode` v3.0.3

- Generated: 2026-07-29 10:16:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4e168dadb0dca79c981e649173b04ef2cab3ed597ce99f246154b44b881cc92f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `display-posts-shortcode.php:892` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:display_posts_survey_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax be_dps_survey_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          display-posts-shortcode
Version:         3.0.3
Finding:         broken_access_control via authed-ajax:display_posts_survey_dismiss
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_display_posts_survey_dismiss -> be_dps_survey_dismiss()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
