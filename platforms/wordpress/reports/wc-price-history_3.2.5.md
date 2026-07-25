# Vulnerability Scan Report — `wc-price-history` v3.2.5

- Generated: 2026-07-25 06:31:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5e780c6c9f3992ff06acbe25347f1fadc5e919bd0f0dbbe4af633175b0ed0ce2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `app/PriorPrice/Ajax.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wc_price_history_first_scan_finished_notice_dismissed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax first_scan_finished_notice_dismissed() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/PriorPrice/Database/AdminNotice.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wc_price_history_migration_notice_dismissed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax migration_notice_dismissed() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wc-price-history
Version:         3.2.5
Finding:         broken_access_control via authed-ajax:wc_price_history_first_scan_finished_notice_dismissed
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wc_price_history_first_scan_finished_notice_dismissed -> first_scan_fini
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
