# Vulnerability Scan Report — `convert-rank-math-faq-to-accordion` v1.0.6

- Generated: 2026-07-17 08:54:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5a50f736cb236e94fa12842fe751541111a3af8412e329247394f29f0ea788c0`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/inbrmfa-admin.php:291` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:INBRMFA_reset_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax INBRMFA_reset_settings() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          convert-rank-math-faq-to-accordion
Version:         1.0.6
Finding:         broken_access_control via authed-ajax:INBRMFA_reset_settings
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_INBRMFA_reset_settings -> INBRMFA_reset_settings()
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
