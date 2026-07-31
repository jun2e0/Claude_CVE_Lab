# Vulnerability Scan Report — `custom-sidebars` v3.38

- Generated: 2026-07-31 05:56:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e9d0325b6622325a4345ae484fdcdee411467924fc851832f02cb71367694df5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 4 |
| ⚫ likely_false_positive | 8 |

> Knowledge base has 8 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `inc/class-custom-sidebars-editor.php:1453` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/class-custom-sidebars-editor.php
+++ b/inc/class-custom-sidebars-editor.php
@@ -1453 +1453 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		$status = add_option( $name, $value, '', 'no' );
```

### 🔵 OPTIONS_WRITE — `inc/class-custom-sidebars-editor.php:1455` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/class-custom-sidebars-editor.php
+++ b/inc/class-custom-sidebars-editor.php
@@ -1455 +1455 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( $name, $value );
```

### 🔵 OPTIONS_WRITE — `inc/class-custom-sidebars-editor.php:1479` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches add_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/class-custom-sidebars-editor.php
+++ b/inc/class-custom-sidebars-editor.php
@@ -1479 +1479 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		$status = add_option( $this->allow_author_name, $value, '', 'no' );
```

### 🔵 OPTIONS_WRITE — `inc/class-custom-sidebars-editor.php:1481` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/class-custom-sidebars-editor.php
+++ b/inc/class-custom-sidebars-editor.php
@@ -1481 +1481 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( $this->allow_author_name, $value );
```

## Cross-verified false positives

### ⚫ LFI — `inc/class-custom-sidebars-export.php:415` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/class-custom-sidebars-export.php
+++ b/inc/class-custom-sidebars-export.php
@@ -415 +415 @@
+			// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 			$content = file_get_contents( $_FILES['data']['tmp_name'] );
```

### ⚫ XSS — `inc/class-custom-sidebars-cloning.php:203` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-custom-sidebars-cloning.php
+++ b/inc/class-custom-sidebars-cloning.php
@@ -203 +203 @@
+		// FIX: esc_html( $data['group'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="csb_clone[group]" class="csb-clone-group" value="<?php echo esc_attr( $data['group'] ); ?>" />
```

### ⚫ XSS — `inc/class-custom-sidebars-cloning.php:204` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-custom-sidebars-cloning.php
+++ b/inc/class-custom-sidebars-cloning.php
@@ -204 +204 @@
+		// FIX: esc_html( $data['state'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="csb_clone[state]" class="csb-clone-state" value="<?php echo esc_attr( $data['state'] ); ?>" />
```

### ⚫ XSS — `inc/class-custom-sidebars-visibility.php:206` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-custom-sidebars-visibility.php
+++ b/inc/class-custom-sidebars-visibility.php
@@ -206 +206 @@
+		// FIX: esc_html( $is_visible )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="csb_visible" class="csb-visible-flag" value="<?php echo esc_attr( $is_visible ); ?>" />
```

### ⚫ BROKEN_ACCESS_CONTROL — `inc/class-custom-sidebars-checkup-notification.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:custom_sidebars_checkup_notification_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `inc/class-custom-sidebars-editor.php:81` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:custom_sidebars_metabox_roles`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax update_custom_sidebars_metabox_roles() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `inc/class-custom-sidebars-editor.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:custom_sidebars_metabox_custom_taxonomies`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax update_custom_sidebars_metabox_custom_taxonomies() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `inc/class-custom-sidebars-editor.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:custom_sidebars_allow_author`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax update_custom_sidebars_allow_author() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          custom-sidebars
Version:         3.38
Finding:         options_write via add_option
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 8
Root Cause:      $status = add_option( $name, $value, '', 'no' );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
