# Vulnerability Scan Report — `wp-spam-question-filter` v1.0.1

- Generated: 2026-08-19 13:50:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3c03a21901678cea6820907fe1c6cc7b89809010ea18664fe5ad3267f49d05ff`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `wp-spam-question-filter.php:51` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches add_option

**Suggested fix (diff):**

```diff
--- a/wp-spam-question-filter.php
+++ b/wp-spam-question-filter.php
@@ -51 +51 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 if(get_option('wp_spam_question_filter_answers') === false) add_option('wp_spam_question_filter_answers', array(array('nine', '9')));
```

### 🟢 OPTIONS_WRITE — `wp-spam-question-filter.php:90` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp-spam-question-filter.php
+++ b/wp-spam-question-filter.php
@@ -90 +90 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('wp_spam_question_filter_answers', array(get_option('wp_spam_question_filter_answers')));
```

### 🔵 OPTIONS_WRITE — `wp-spam-question-filter.php:281` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp-spam-question-filter.php
+++ b/wp-spam-question-filter.php
@@ -281 +281 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('wp_spam_question_filter_enable',(bool)$_POST['wp_spam_question_filter_enabled']);
```

### 🔵 OPTIONS_WRITE — `wp-spam-question-filter.php:282` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp-spam-question-filter.php
+++ b/wp-spam-question-filter.php
@@ -282 +282 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('wp_spam_question_filter_prefix', $_POST['wp_spam_question_filter_prefix']);
```

---

```
======================================
Round Summary

Target:          wp-spam-question-filter
Version:         1.0.1
Finding:         options_write via add_option
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      if(get_option('wp_spam_question_filter_answers') === false) add_option('wp_spam_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
