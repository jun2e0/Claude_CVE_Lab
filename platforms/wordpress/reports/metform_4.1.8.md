# Vulnerability Scan Report — `metform` v4.1.8

- Generated: 2026-07-31 13:51:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `80c1d411156743fdde61229f5827306ac9510c41e23fbca20bb7549cf6c4c3a6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| ⚪ needs_review | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `core/integrations/onboard/classes/utils.php:31` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/core/integrations/onboard/classes/utils.php
+++ b/core/integrations/onboard/classes/utils.php
@@ -31 +31 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option(self::$key, $data_all);
```

### 🟢 OPTIONS_WRITE — `utils/util.php:24` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/utils/util.php
+++ b/utils/util.php
@@ -24 +24 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option(  self::$key, $data_all );
```

### ⚪ XSS — `core/integrations/onboard/views/settings-sections/widgets.php:13` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/integrations/onboard/views/settings-sections/widgets.php
+++ b/core/integrations/onboard/views/settings-sections/widgets.php
@@ -13 +13 @@
+// FIX: esc_html( $_GET['met-onboard-steps'] )   /* or esc_attr / wp_kses_post depending on context */
 <div class="mf-admin-fields-container <?php echo isset($_GET['met-onboard-steps']) && $_GET['met-onboard-steps'] == 'loaded' ? 'mf-admin-widgets-container' : 'mf-admin-widget-list';  ?>">
```

---

```
======================================
Round Summary

Target:          metform
Version:         4.1.8
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      update_option(self::$key, $data_all);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
