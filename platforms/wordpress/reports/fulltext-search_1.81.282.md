# Vulnerability Scan Report — `fulltext-search` v1.81.282

- Generated: 2026-07-17 13:43:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7b964772a9654385ea6e7ae08d342f152d52aedc0c26c6ee9f1dc0c0f9131977`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `fulltext-search.php:278` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpfts_autocomplete`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler wpfts_autocomplete_proc() reads/renders post content or meta with NO authorization guard (no current_user_can/nonce/post_password_required). Possible broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          fulltext-search
Version:         1.81.282
Finding:         broken_access_control via unauth-ajax:wpfts_autocomplete
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wpfts_autocomplete -> wpfts_autocomplete_proc()
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
