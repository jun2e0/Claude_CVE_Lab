# Vulnerability Scan Report — `permalink-manager` v2.6.0

- Generated: 2026-08-12 04:44:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `094ef30afaf8b25caf055f6e5b7368819b2c30154642b7cafaf93531e97bdeb0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 3 |
| 🟢 likely_true_positive_dataflow | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 SQLI — `includes/core/permalink-manager-uri-functions-post.php:497` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/core/permalink-manager-uri-functions-post.php
+++ b/includes/core/permalink-manager-uri-functions-post.php
@@ -497 +497 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 return $wpdb->get_results( $query, ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared
```

### 🟢 OPTIONS_WRITE — `includes/core/permalink-manager-permastructures-functions.php:50` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $permastructures)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/core/permalink-manager-permastructures-functions.php
+++ b/includes/core/permalink-manager-permastructures-functions.php
@@ -50 +50 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option( 'permalink-manager-permastructs', $permastructures );
```

### 🔶 AUTH_BYPASS — `includes/integrations/permalink-manager-language-plugins.php:660` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with == not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with == not hash_equals (HIGH) from SLASHED-REQUEST in prepend_lang_prefix - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/integrations/permalink-manager-language-plugins.php:667` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with == not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with == not hash_equals (HIGH) from SLASHED-REQUEST in prepend_lang_prefix - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/integrations/permalink-manager-language-plugins.php:699` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with == not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with == not hash_equals (HIGH) from SLASHED-REQUEST in append_lang_prefix - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          permalink-manager
Version:         2.6.0
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      return $wpdb->get_results( $query, ARRAY_A ); // phpcs:ignore WordPress.DB.Direc
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
