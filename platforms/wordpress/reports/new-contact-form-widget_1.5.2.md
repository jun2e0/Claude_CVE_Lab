# Vulnerability Scan Report — `new-contact-form-widget` v1.5.2

- Generated: 2026-08-03 07:48:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b6e161736e739018abdb1a479de07d67b72cd39ea94994b4ed5a8d5311b42e92`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `new-contact-form-widget.php:55` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:submit_user_query`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler submit_user_query_handle() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['cfw_query_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `new-contact-form-widget.php:54` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:submit_user_query`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax submit_user_query_handle() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `all-query-page.php:155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/all-query-page.php
+++ b/all-query-page.php
@@ -155 +155 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $new_all_contact_queries_result )   /* never interpolate raw */
 $new_all_contact_queries_result = $wpdb->get_results("SELECT * FROM `$contact_form_table_name` ORDER BY date_time DESC LIMIT $per_page OFFSET $start", OBJECT );
```

---

```
======================================
Round Summary

Target:          new-contact-form-widget
Version:         1.5.2
Finding:         broken_access_control via unauth-ajax:submit_user_query
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      submit_user_query -> submit_user_query_handle()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
