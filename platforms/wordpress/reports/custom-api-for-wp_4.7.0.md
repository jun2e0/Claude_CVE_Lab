# Vulnerability Scan Report — `custom-api-for-wp` v4.7.0

- Generated: 2026-08-19 14:53:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b0fadfbeaa626ccea11071b1b0456aea5d3e34730eea75dfd924b3bf03df86c0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 3 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `classes/Common/Functionality/Mo-user/class-mo-user.php:202` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $password)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/Common/Functionality/Mo-user/class-mo-user.php
+++ b/classes/Common/Functionality/Mo-user/class-mo-user.php
@@ -202 +202 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 DB_Utils::update_option( $option_name, $user_details );
```

### 🟢 OPTIONS_WRITE — `classes/Common/Functionality/Mo-user/class-mo-user.php:212` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $password)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/Common/Functionality/Mo-user/class-mo-user.php
+++ b/classes/Common/Functionality/Mo-user/class-mo-user.php
@@ -212 +212 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 DB_Utils::update_option( $option_name, $user_details );
```

### 🟢 OPTIONS_WRITE — `classes/Common/Utils/class-db-utils.php:29` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/Common/Utils/class-db-utils.php
+++ b/classes/Common/Utils/class-db-utils.php
@@ -29 +29 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $return_value = ( is_multisite() ) ? update_site_option( $key, $value ) : update_option( $key, $value );
```

### 🔶 XSS — `classes/Common/Views/Common/class-display-common.php:122` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=mo_caw_message)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          custom-api-for-wp
Version:         4.7.0
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      DB_Utils::update_option( $option_name, $user_details );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
