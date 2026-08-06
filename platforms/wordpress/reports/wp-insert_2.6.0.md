# Vulnerability Scan Report — `wp-insert` v2.6.0

- Generated: 2026-08-06 01:14:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f1af66067a7dead6c19fd8e26e4e6d4629d06000de0d2f759bdf3291f5ec30b4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 14 |
| 🟣 authz_review | 14 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/general/legalpages/functions.php:65` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wp_insert_legalpages_privacy_policy_form_save_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wp_insert_legalpages_privacy_policy_form_save_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/general/legalpages/functions.php:76` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wp_insert_legalpages_privacy_policy_form_generate_page_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wp_insert_legalpages_privacy_policy_form_generate_page_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/general/legalpages/functions.php:164` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wp_insert_legalpages_terms_conditions_form_save_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wp_insert_legalpages_terms_conditions_form_save_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/general/legalpages/functions.php:175` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wp_insert_legalpages_terms_conditions_form_generate_page_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wp_insert_legalpages_terms_conditions_form_generate_page_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/general/legalpages/functions.php:263` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wp_insert_legalpages_disclaimer_form_save_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wp_insert_legalpages_disclaimer_form_save_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/general/legalpages/functions.php:274` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wp_insert_legalpages_disclaimer_form_generate_page_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wp_insert_legalpages_disclaimer_form_generate_page_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/general/legalpages/functions.php:362` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wp_insert_legalpages_copyright_form_save_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wp_insert_legalpages_copyright_form_save_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/general/legalpages/functions.php:373` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wp_insert_legalpages_copyright_form_generate_page_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wp_insert_legalpages_copyright_form_generate_page_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/general/trackingcodes/functions.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wp_insert_trackingcodes_google_analytics_form_save_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wp_insert_trackingcodes_google_analytics_form_save_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/general/trackingcodes/functions.php:110` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wp_insert_trackingcodes_header_form_save_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wp_insert_trackingcodes_header_form_save_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/general/trackingcodes/functions.php:179` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wp_insert_trackingcodes_footer_form_save_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wp_insert_trackingcodes_footer_form_save_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/core/abtesting/module.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wp_insert_abtesting_configuration_form_save_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wp_insert_abtesting_configuration_form_save_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/core/adstxt/adsense.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wp_insert_adstxt_adsense_admin_notice_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax wp_insert_adstxt_adsense_admin_notice_dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/core/controlpanel/module.php:77` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wp_insert_admin_notice_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wp_insert_admin_notice_dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-insert
Version:         2.6.0
Finding:         broken_access_control via authed-ajax:wp_insert_legalpages_privacy_policy_form_save_action
Status:          authz_review
Candidates:      14  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wp_insert_legalpages_privacy_policy_form_save_action -> wp_insert_legalp
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
