# Vulnerability Scan Report — `sinatra-core` v1.0.5

- Generated: 2026-08-11 07:13:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a90b8601b047f74658b68800057fe38ff66c207da2cd2e9b40611318f1f25bbc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 3 |

## Findings (candidates / confirmed)

### 🟠 PRIVILEGE_ESCALATION — `includes/admin/demo-library/importers/class-wordpress-importer.php:367` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_insert_user_role`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_insert_user_role with no sanitizer/guard on the path. Dataflow: PRIVILEGE_ESCALATION candidate via dataflow [multi-hop]: taint reaches wp_insert_user_role

**Suggested fix (diff):**

```diff
--- a/includes/admin/demo-library/importers/class-wordpress-importer.php
+++ b/includes/admin/demo-library/importers/class-wordpress-importer.php
@@ -367 +367 @@
+					// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 					$user_id = wp_insert_user( $user_data );
```

### 🟠 XSS — `includes/admin/demo-library/importers/class-wordpress-importer.php:377` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/demo-library/importers/class-wordpress-importer.php
+++ b/includes/admin/demo-library/importers/class-wordpress-importer.php
@@ -377 +377 @@
+						// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 						echo ' ' . $user_id->get_error_message();
```

### 🔶 XSS — `includes/admin/demo-library/importers/class-customizer-import-export.php:138` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=wpforms_settings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/admin/demo-library/importers/class-options-import-export.php:250` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=wpforms_settings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/admin/demo-library/importers/class-widgets-import-export.php:333` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=wpforms_settings)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          sinatra-core
Version:         1.0.5
Finding:         privilege_escalation via wp_insert_user_role
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      $user_id = wp_insert_user( $user_data );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
