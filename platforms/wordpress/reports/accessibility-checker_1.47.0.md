# Vulnerability Scan Report — `accessibility-checker` v1.47.0

- Generated: 2026-07-25 15:21:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `24a8a233a468161c2ae1ffde79502a24ceb500bfa884ff0661a635cd0716502d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 8 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-admin-notices.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:edac_black_friday_notice_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax edac_black_friday_notice_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-admin-notices.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:edac_gaad_presale_notice_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax edac_gaad_presale_notice_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-admin-notices.php:39` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:edac_gaad_sale_notice_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax edac_gaad_sale_notice_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-admin-notices.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:edac_review_notice_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax edac_review_notice_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-ajax.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:edac_dismiss_welcome_cta_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_welcome_cta() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-ajax.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:edac_dismiss_dashboard_cta_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_dashboard_cta() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/opt-in/class-email-opt-in.php:183` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:edac_email_opt_in_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax handle_email_opt_in() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/opt-in/class-email-opt-in.php:184` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:edac_email_opt_in_closed_modal_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax handle_email_opt_in_closed_modal() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          accessibility-checker
Version:         1.47.0
Finding:         broken_access_control via authed-ajax:edac_black_friday_notice_ajax
Status:          authz_review
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_edac_black_friday_notice_ajax -> edac_black_friday_notice_ajax()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
