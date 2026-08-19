# Vulnerability Scan Report — `trash-duplicate-and-301-redirect` v1.9.1

- Generated: 2026-08-19 10:07:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6aa14916df3ae4d90ac734af3063aee153866575a53bcca347b0291154028ad1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟢 CONTENT_DELETE — `redirect_admin.php:247` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. CONTENT_DELETE candidate via dataflow [interprocedural (param $delete_sel_id)]: taint reaches wpdb_delete

**Suggested fix (diff):**

```diff
--- a/redirect_admin.php
+++ b/redirect_admin.php
@@ -247 +247 @@
+// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 $wpdb->delete( $table, array( 'ID' => absint( $delete_sel_id[ $i ] ) ) );
```

### 🟢 CONTENT_DELETE — `trash-duplicates-admin.php:857` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. CONTENT_DELETE candidate via dataflow [interprocedural (param $trash_ind_id)]: taint reaches wp_delete_post

**Suggested fix (diff):**

```diff
--- a/trash-duplicates-admin.php
+++ b/trash-duplicates-admin.php
@@ -857 +857 @@
+// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 if ( wp_trash_post( $trash_ind_id ) === false ) :
```

### 🟢 CONTENT_DELETE — `trash-duplicates-admin.php:924` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. CONTENT_DELETE candidate via dataflow [interprocedural (param $trash_sel_id)]: taint reaches wpdb_delete

**Suggested fix (diff):**

```diff
--- a/trash-duplicates-admin.php
+++ b/trash-duplicates-admin.php
@@ -924 +924 @@
+// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 $wpdb->delete( $tbl_nm, array( 'ID' => $del_permanent ) );
```

### 🔵 CONTENT_DELETE — `trash-duplicates-admin.php:907` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_delete_post, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/trash-duplicates-admin.php
+++ b/trash-duplicates-admin.php
@@ -907 +907 @@
+					// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 					wp_trash_post( $remove_id[ $i ] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `trash-duplicates.php:312` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tdrd_submit_optin`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax tdrd_submit_optin() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `trash-duplicates-admin.php:362` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $offset reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          trash-duplicate-and-301-redirect
Version:         1.9.1
Finding:         content_delete via wpdb_delete
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      $wpdb->delete( $table, array( 'ID' => absint( $delete_sel_id[ $i ] ) ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
