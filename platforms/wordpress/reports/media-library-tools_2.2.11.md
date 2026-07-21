# Vulnerability Scan Report — `media-library-tools` v2.2.11

- Generated: 2026-07-17 05:10:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `efe0e885cadfc77519290eeb71a792f304220a9d8b5a0dca020a03b9ec71041f`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 4 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `app/Controllers/Hooks/Ajax.php:57` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tsmlt_update_option`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_option() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Controllers/Hooks/Ajax.php:88` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tsmlt_used_where_scan_batch`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax used_where_scan_batch() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Controllers/Hooks/Ajax.php:92` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tsmlt_used_where_get_results`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax used_where_get_results() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Controllers/Hooks/Ajax.php:96` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tsmlt_used_where_trash`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax used_where_trash() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          media-library-tools
Version:         2.2.11
Finding:         broken_access_control via authed-ajax:tsmlt_update_option
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_tsmlt_update_option -> update_option()
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
