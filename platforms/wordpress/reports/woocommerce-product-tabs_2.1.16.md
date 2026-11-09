# Vulnerability Scan Report — `woocommerce-product-tabs` v2.1.16

- Generated: 2026-11-09 10:42:05Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7ffd1b09427469a094f15cdf1a2aafb5df30baba4a563e16d679dc39dfcb4acf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 2 |
| ⚪ needs_review | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 AUTH_BYPASS — `dependencies/barn2/setup-wizard/src/Api.php:115` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_set_current_user`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_set_current_user with no sanitizer/guard on the path. Dataflow: AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches wp_set_current_user

**Suggested fix (diff):**

```diff
--- a/dependencies/barn2/setup-wizard/src/Api.php
+++ b/dependencies/barn2/setup-wizard/src/Api.php
@@ -115 +115 @@
+                // FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
                 \wp_set_current_user($user_id);
```

### ⚪ XSS — `src/Admin/Single_Tab.php:323` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Single_Tab.php
+++ b/src/Admin/Single_Tab.php
@@ -323 +323 @@
+		// FIX: esc_html( $priority )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input type="number" name="_wpt_option_priority" id="_wpt_option_priority" value="' . $priority . '" min="0" style="max-width:70px;"/>';
```

### 🔶 AUTH_BYPASS — `dependencies/barn2/setup-wizard/src/Api.php:115` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login as request-chosen user`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:CRITICAL
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login as request-chosen user (CRITICAL) from SLASHED-REQUEST in maybe_authenticate_from_cookie - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `dependencies/barn2/barn2-lib/src/Plugin/License/Admin/License_Notices.php:197` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_dismiss_notice is [NO-GUARD | CRITICAL] with guard=wp_ajax_barn2_dismiss_notice and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woocommerce-product-tabs
Version:         2.1.16
Finding:         auth_bypass via wp_set_current_user
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      \wp_set_current_user($user_id);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
