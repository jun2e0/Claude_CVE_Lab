# Vulnerability Scan Report — `elex-woocommerce-google-product-feed-plugin-basic` v1.4.5

- Generated: 2026-10-06 11:19:57Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a20a13afdcd5587e967328359ea5a4703bcc4e6f63a25fcfca5e1126bd414092`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 3 |
| 🟣 authz_review | 3 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/elex-ajax-functions.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:elex_gpf_generate_feed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax elex_gpf_generate_feed() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/elex-manage-feed-ajax.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:elex_gpf_manage_feed_remove_file`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax elex_gpf_manage_feed_remove_file() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/elex-save-settings-tab-fields.php:9` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:elex_gpf_save_settings_tab_field`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax elex_gpf_save_settings_tab_field_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          elex-woocommerce-google-product-feed-plugin-basic
Version:         1.4.5
Finding:         broken_access_control via authed-ajax:elex_gpf_generate_feed
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_elex_gpf_generate_feed -> elex_gpf_generate_feed()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
