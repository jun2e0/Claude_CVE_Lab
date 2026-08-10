# Vulnerability Scan Report — `the-future-is-now` v3.3.8

- Generated: 2026-08-10 11:28:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `baea594afe702c5b680e1aefae48880c4ad12abb6447008eab95350b6d925e4f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 3 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `the-future-is-now.php:350` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/the-future-is-now.php
+++ b/the-future-is-now.php
@@ -350 +350 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('futurenow_post_types', $sanitized_types);
```

### 🔵 OPTIONS_WRITE — `the-future-is-now.php:342` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/the-future-is-now.php
+++ b/the-future-is-now.php
@@ -342 +342 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('futurenow_show_admin_as_published', isset($_POST['admin_p']) ? '1' : '0');
```

### 🔵 OPTIONS_WRITE — `the-future-is-now.php:343` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/the-future-is-now.php
+++ b/the-future-is-now.php
@@ -343 +343 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('futurenow_show_future_in_archives', isset($_POST['arch_p']) ? '1' : '0');
```

### 🔵 OPTIONS_WRITE — `the-future-is-now.php:344` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/the-future-is-now.php
+++ b/the-future-is-now.php
@@ -344 +344 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('futurenow_show_future_in_calendar', isset($_POST['cal_p']) ? '1' : '0');
```

---

```
======================================
Round Summary

Target:          the-future-is-now
Version:         3.3.8
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      update_option('futurenow_post_types', $sanitized_types);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
