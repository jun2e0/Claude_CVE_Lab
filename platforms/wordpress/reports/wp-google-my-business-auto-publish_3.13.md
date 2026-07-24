# Vulnerability Scan Report — `wp-google-my-business-auto-publish` v3.13

- Generated: 2026-07-24 01:56:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `353ae827c7e0713fa23f4e97771fd9faedee92e4de804ed0db6ad8e07c460e20`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `wp-google-my-business-auto-publish.php:744` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-google-my-business-auto-publish.php
+++ b/wp-google-my-business-auto-publish.php
@@ -744 +744 @@
+// FIX: esc_html( $selectedItems )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_google_my_business_auto_publish_render_location_list_items($selectedItems);
```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-google-my-business-auto-publish.php:889` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:save_authentication_details`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wp_google_my_business_auto_publish_save_authentication_details() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-google-my-business-auto-publish.php:2376` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:delete_gmb_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wp_google_my_business_auto_publish_delete_all_plugin_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-google-my-business-auto-publish
Version:         3.13
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      echo wp_google_my_business_auto_publish_render_location_list_items($selectedItem
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
