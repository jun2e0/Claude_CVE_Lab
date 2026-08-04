# Vulnerability Scan Report — `block-options` v1.40.6

- Generated: 2026-08-04 05:56:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `077f19571390197f2f140dd57137c1c0ba2be024f04309c2756d6cfa6ac4a39c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `includes/addons/template-library/models/gutenberghub-template-library-connections.php:97` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $access_key/$connection_uri/$metadata/$product_id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/addons/template-library/models/gutenberghub-template-library-connections.php
+++ b/includes/addons/template-library/models/gutenberghub-template-library-connections.php
@@ -97 +97 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( self::$option_name, $connections );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/notices/class-editorskit-support-notice.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_editorskit_support_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          block-options
Version:         1.40.6
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      update_option( self::$option_name, $connections );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
