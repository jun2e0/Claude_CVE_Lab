# Vulnerability Scan Report — `reviso-for-bricks` v1.6.3

- Generated: 2026-09-16 04:15:32Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2dc04a7f11485d4885f778cedb7f1be267aacb2614f61fddf716dc14bb1e44f6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 5 |
| 🟣 authz_review | 2 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `includes/admin/class-settings.php:42` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-settings.php
+++ b/includes/admin/class-settings.php
@@ -42 +42 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option(self::OPTION_KEY, $options);
```

### 🟢 OPTIONS_WRITE — `includes/class-local-mcp.php:79` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $on)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-local-mcp.php
+++ b/includes/class-local-mcp.php
@@ -79 +79 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option(self::OPT_ENABLED, $on ? 1 : 0, false);
```

### 🟢 OPTIONS_WRITE — `includes/class-portal-client.php:88` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $off)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-portal-client.php
+++ b/includes/class-portal-client.php
@@ -88 +88 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option(self::OPT_DISABLED, $off ? 1 : 0, false);
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/comments/class-comments.php:74` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:reviso_resolve_comment`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'reviso_resolve_comment' -> ajax_resolve_comment() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/review-mode/class-review-mode.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:reviso_mark_review_complete`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_mark_review_complete() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/modules/comments/class-comments.php:3268` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in handle_uploads (reach=AJAX-NOPRIV) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/class-user-state.php:45` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from SLASHED-REQUEST in set - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/modules/comments/class-comments.php:1165` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_edit_comment is [NO-GUARD | HIGH] with guard=wp_ajax_nopriv_reviso_edit_comment,wp_ajax_reviso_edit_comment and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/modules/review-mode/class-review-mode.php:2027` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_mark_review_complete is [NO-GUARD | HIGH] with guard=wp_ajax_nopriv_reviso_mark_review_complete,wp_ajax_reviso_mark_review_complete and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/modules/review-mode/class-review-mode.php:2439` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_review_done_all is [NO-GUARD | HIGH] with guard=wp_ajax_nopriv_reviso_review_done_all,wp_ajax_reviso_review_done_all and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          reviso-for-bricks
Version:         1.6.3
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      10  FalsePositives(x-verified): 0
Root Cause:      update_option(self::OPTION_KEY, $options);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
