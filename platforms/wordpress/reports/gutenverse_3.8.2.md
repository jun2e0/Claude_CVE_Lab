# Vulnerability Scan Report — `gutenverse` v3.8.2

- Generated: 2026-08-11 07:13:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5903bbae87043cf38ac71531975237bb3c2762fb2324f7f7f62148a9f72d2480`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 9 |
| 🔶 axis_review | 6 |
| 🟣 authz_review | 4 |
| 🟣 authz_review | 4 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `lib/framework/includes/class-api.php:1417` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/lib/framework/includes/class-api.php
+++ b/lib/framework/includes/class-api.php
@@ -1417 +1417 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( "gutenverse_{$notice_id}", true, false );
```

### 🟠 OPTIONS_WRITE — `lib/framework/includes/class-api.php:1859` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/lib/framework/includes/class-api.php
+++ b/lib/framework/includes/class-api.php
@@ -1859 +1859 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'gvnews_settings', $data['gvnews_settings'], false );
```

### 🟠 OPTIONS_WRITE — `lib/framework/includes/class-api.php:2061` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches add_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches add_option

**Suggested fix (diff):**

```diff
--- a/lib/framework/includes/class-api.php
+++ b/lib/framework/includes/class-api.php
@@ -2061 +2061 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			$result = add_option( $option_name, $data, '', false );
```

### 🟠 OPTIONS_WRITE — `lib/framework/includes/class-api.php:2063` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/lib/framework/includes/class-api.php
+++ b/lib/framework/includes/class-api.php
@@ -2063 +2063 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			$result = update_option( $option_name, $data, false );
```

### 🟠 LFI — `lib/framework/includes/class-api.php:2075` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/lib/framework/includes/class-api.php
+++ b/lib/framework/includes/class-api.php
@@ -2075 +2075 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include  = $request->get_param( 'include' );
```

### 🟠 LFI — `lib/framework/includes/class-api.php:2082` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/lib/framework/includes/class-api.php
+++ b/lib/framework/includes/class-api.php
@@ -2082 +2082 @@
+				// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 				'include'    => $include,
```

### 🟠 LFI — `lib/framework/includes/class-api.php:2107` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/lib/framework/includes/class-api.php
+++ b/lib/framework/includes/class-api.php
@@ -2107 +2107 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include   = $request->get_param( 'include' );
```

### 🟠 LFI — `lib/framework/includes/class-api.php:2114` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/lib/framework/includes/class-api.php
+++ b/lib/framework/includes/class-api.php
@@ -2114 +2114 @@
+			// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 			'include'   => $include,
```

### 🟠 PLUGIN_INSTALL — `lib/framework/includes/class-api.php:2435` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `switch_theme`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches switch_theme with no sanitizer/guard on the path. Dataflow: PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches switch_theme

**Suggested fix (diff):**

```diff
--- a/lib/framework/includes/class-api.php
+++ b/lib/framework/includes/class-api.php
@@ -2435 +2435 @@
+			// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 			switch_theme( $stylesheet );
```

### ⚪ PLUGIN_INSTALL — `lib/framework/includes/class-api.php:813` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `switch_theme`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/framework/includes/class-api.php
+++ b/lib/framework/includes/class-api.php
@@ -813 +813 @@
+			// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 			switch_theme( $slug );
```

### ⚪ LFI — `lib/framework/includes/class-api.php:1701` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/framework/includes/class-api.php
+++ b/lib/framework/includes/class-api.php
@@ -1701 +1701 @@
+				// FIX: use an allowlist; validate_file($theme) and restrict to a known base dir
 				if ( ! in_array( (int) $theme->id, $filters['include'], true ) ) {
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-upgrader.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gutenverse_upgrader_page_content_close`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax upgrader_page_content_close() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-upgrader.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gutenverse_upgrader_page_upgrade_close`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax upgrader_page_upgrade_close() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/framework/init.php:203` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gutenverse_compatibility_notice_close`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax compatibility_notice_close() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/framework/includes/class-upgrader.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gutenverse_upgrader_framework_init_close`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax upgrader_framework_init_close() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `lib/framework/includes/class-import-template.php:63` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in install_templates (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-banner.php:107` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler close is [NO-GUARD | CRITICAL] with guard=wp_ajax_gutenverse_notice_close and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-banner.php:115` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler review is [NO-GUARD | CRITICAL] with guard=wp_ajax_gutenverse_notice_review and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-upgrader.php:136` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler upgrader_page_content_close is [NO-GUARD | CRITICAL] with guard=wp_ajax_gutenverse_upgrader_page_content_close and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-upgrader.php:143` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler upgrader_page_upgrade_close is [NO-GUARD | CRITICAL] with guard=wp_ajax_gutenverse_upgrader_page_upgrade_close and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `lib/framework/includes/class-upgrader.php:32` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler upgrader_framework_init_close is [NO-GUARD | CRITICAL] with guard=wp_ajax_gutenverse_upgrader_framework_init_close and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          gutenverse
Version:         3.8.2
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      21  FalsePositives(x-verified): 0
Root Cause:      update_option( "gutenverse_{$notice_id}", true, false );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
