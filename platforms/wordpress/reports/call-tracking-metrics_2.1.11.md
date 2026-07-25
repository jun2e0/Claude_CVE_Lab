# Vulnerability Scan Report — `call-tracking-metrics` v2.1.11

- Generated: 2026-07-25 05:09:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c6f569fb2013224c53bb163d35388f8af4f083cf7fa60140876d27c629379aa1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 3 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Ajax/ApiAjax.php:73` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ctm_test_api_connection`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxTestApiConnection() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Ajax/FormAjax.php:81` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ctm_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxDismissNotice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Ajax/SystemAjax.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ctm_auto_fix_issues`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxAutoFixIssues() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          call-tracking-metrics
Version:         2.1.11
Finding:         broken_access_control via authed-ajax:ctm_test_api_connection
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_ctm_test_api_connection -> ajaxTestApiConnection()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
