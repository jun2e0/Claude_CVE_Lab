# Vulnerability Scan Report — `connector-civicrm-mcrestface` v1.0.12

- Generated: 2026-08-24 07:24:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8130fbe71dcda21a6e78ff37b99a6ac4ae3cb340c09200a92a8b48a6c77fae5d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🟠 CONTENT_DELETE — `CMRF/Wordpress/Admin/AdminPage.php:83` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb_delete with no sanitizer/guard on the path. Dataflow: CONTENT_DELETE candidate via dataflow [multi-hop]: taint reaches wpdb_delete

**Suggested fix (diff):**

```diff
--- a/CMRF/Wordpress/Admin/AdminPage.php
+++ b/CMRF/Wordpress/Admin/AdminPage.php
@@ -83 +83 @@
+        // FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
         $wpdb->delete($wpdb->get_blog_prefix() . 'wpcivimrf_profile', ["id" => (int) $_REQUEST[ 'profile_id' ]]);
```

### 🔶 SQL_INJECTION — `CMRF/Wordpress/Admin/AdminPage.php:104` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $profile reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `CMRF/Wordpress/Admin/AdminPage.php:121` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $profile reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          connector-civicrm-mcrestface
Version:         1.0.12
Finding:         content_delete via wpdb_delete
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $wpdb->delete($wpdb->get_blog_prefix() . 'wpcivimrf_profile', ["id" => (int) $_R
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
