# Vulnerability Scan Report — `zoho-flow` v2.14.4

- Generated: 2026-08-10 03:28:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `73434e36017572cc6ce4d71071ab2320518d1c9c3325af2021beb36f00d88bf8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### ⚪ PRIVILEGE_ESCALATION — `integrations/wordpress-org/wordpress-org.php:1536` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_insert_user_role`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/integrations/wordpress-org/wordpress-org.php
+++ b/integrations/wordpress-org/wordpress-org.php
@@ -1536 +1536 @@
+		// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 		$user_id = wp_insert_user($request_obj);
```

### ⚪ PRIVILEGE_ESCALATION — `integrations/wordpress-org/wordpress-org.php:1577` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_insert_user_role`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/integrations/wordpress-org/wordpress-org.php
+++ b/integrations/wordpress-org/wordpress-org.php
@@ -1577 +1577 @@
+		// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 		$user_id = wp_update_user($request_obj);
```

### 🔶 SQL_INJECTION — `integrations/quiz-maker/quiz-maker.php:108` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $result reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `integrations/lifter-lms/lifter-lms.php:361` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with == not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with == not hash_equals (HIGH) from REST-PARAM in handle_get_queries - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          zoho-flow
Version:         2.14.4
Finding:         privilege_escalation via wp_insert_user_role
Status:          needs_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $user_id = wp_insert_user($request_obj);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
