# Vulnerability Scan Report — `ymc-smart-filter` v3.12.7

- Generated: 2026-07-25 02:02:18Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `48cd4929337e19771138524e63c2b08e5acce851ccc87c9d16bf44cd90fb1925`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 11 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/core/admin/Ajax.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ymc_get_taxonomy`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ymc_get_taxonomy() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/core/admin/Ajax.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ymc_tax_sort`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ymc_tax_sort() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/core/admin/Ajax.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ymc_term_sort`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ymc_term_sort() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/core/admin/Ajax.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ymc_delete_choices_posts`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ymc_delete_choices_posts() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/core/admin/Ajax.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ymc_delete_choices_icons`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ymc_delete_choices_icons() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/core/admin/Ajax.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ymc_options_icons`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ymc_options_icons() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/core/admin/Ajax.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ymc_options_terms`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ymc_options_terms() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/core/admin/Ajax.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ymc_import_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ymc_import_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/core/admin/Ajax.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ymc_updated_taxonomy`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ymc_updated_taxonomy() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/core/admin/Ajax.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ymc_taxonomy_options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ymc_taxonomy_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/core/admin/Ajax.php:56` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ymc_delete_featured_posts`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ymc_delete_featured_posts() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ymc-smart-filter
Version:         3.12.7
Finding:         broken_access_control via authed-ajax:ymc_get_taxonomy
Status:          authz_review
Candidates:      11  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_ymc_get_taxonomy -> ymc_get_taxonomy()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
