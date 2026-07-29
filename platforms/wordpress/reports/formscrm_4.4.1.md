# Vulnerability Scan Report — `formscrm` v4.4.1

- Generated: 2026-07-29 04:35:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0ac42abdb9f29af8ef68b1e84f0849f15e379fb7ee429e5482e6c2386187efeb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟢 LFI — `includes/formscrm-library/helpers-functions.php:44` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $crm_type)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/formscrm-library/helpers-functions.php
+++ b/includes/formscrm-library/helpers-functions.php
@@ -44 +44 @@
+// FIX: use an allowlist; validate_file($file_path) and restrict to a known base dir
 include_once $file_path;
```

### 🟢 XSS — `includes/formscrm-library/helpers-functions.php:107` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $message)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/formscrm-library/helpers-functions.php
+++ b/includes/formscrm-library/helpers-functions.php
@@ -107 +107 @@
+// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 $message = print_r( $message, true ); //phpcs:ignore
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-review-notice.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:formscrm_dismiss_review_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_review_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          formscrm
Version:         4.4.1
Finding:         lfi via include/require
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      include_once $file_path;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
