# Vulnerability Scan Report — `username-changer` v3.2.9

- Generated: 2026-08-19 10:17:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d36b8c20a0a0d23c50670c7ce898718dff33d431033e003e66903a4794ad3bd4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 PRIVILEGE_ESCALATION — `includes/misc-functions.php:101` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `grant_super_admin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PRIVILEGE_ESCALATION candidate via dataflow [interprocedural (param $new_username/$old_username); second-order stored->read]: taint reaches grant_super_admin

**Suggested fix (diff):**

```diff
--- a/includes/misc-functions.php
+++ b/includes/misc-functions.php
@@ -101 +101 @@
+// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 grant_super_admin( $user_id );
```

### 🟢 CONTENT_DELETE — `includes/misc-functions.php:123` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_term`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. CONTENT_DELETE candidate via dataflow [interprocedural (param $new_username/$old_username); second-order stored->read]: taint reaches wp_delete_term

**Suggested fix (diff):**

```diff
--- a/includes/misc-functions.php
+++ b/includes/misc-functions.php
@@ -123 +123 @@
+// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 wp_delete_term( $current_term->term_id, $coauthors_plus->coauthor_taxonomy );
```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/class-license.php:135` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/class-license.php:197` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/class-license.php:198` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          username-changer
Version:         3.2.9
Finding:         privilege_escalation via grant_super_admin
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      grant_super_admin( $user_id );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
