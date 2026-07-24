# Vulnerability Scan Report — `gwolle-gb` v5.0.2

- Generated: 2026-07-24 08:08:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b8732d7abe455ab0512e20fdc038183776fa423b7e8bf2cc982a0fa144de384b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 10 |
| 🔵 inconclusive_authgated | 22 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🟢 DESERIALIZE — `frontend/gb-meta-fields-display.php:28` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/frontend/gb-meta-fields-display.php
+++ b/frontend/gb-meta-fields-display.php
@@ -28 +28 @@
+// FIX: json_decode($reading) OR unserialize($reading, ['allowed_classes' => false])
 $reading = maybe_unserialize( $reading );
```

### 🟢 DESERIALIZE — `frontend/gb-widget-filters.php:43` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/frontend/gb-widget-filters.php
+++ b/frontend/gb-widget-filters.php
@@ -43 +43 @@
+// FIX: json_decode($widget) OR unserialize($widget, ['allowed_classes' => false])
 $widget = maybe_unserialize( $widget );
```

### 🟢 DESERIALIZE — `functions/gb-meta-fields.php:34` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/functions/gb-meta-fields.php
+++ b/functions/gb-meta-fields.php
@@ -34 +34 @@
+// FIX: json_decode($setting) OR unserialize($setting, ['allowed_classes' => false])
 $setting = maybe_unserialize( $setting );
```

### 🟢 DESERIALIZE — `functions/gb-meta-fields.php:47` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/functions/gb-meta-fields.php
+++ b/functions/gb-meta-fields.php
@@ -47 +47 @@
+// FIX: json_decode($setting) OR unserialize($setting, ['allowed_classes' => false])
 $setting = maybe_unserialize( $setting );
```

### 🟢 DESERIALIZE — `functions/gb-meta-fields.php:60` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/functions/gb-meta-fields.php
+++ b/functions/gb-meta-fields.php
@@ -60 +60 @@
+// FIX: json_decode($setting) OR unserialize($setting, ['allowed_classes' => false])
 $setting = maybe_unserialize( $setting );
```

### 🟢 DESERIALIZE — `functions/gb-meta-fields.php:73` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/functions/gb-meta-fields.php
+++ b/functions/gb-meta-fields.php
@@ -73 +73 @@
+// FIX: json_decode($setting) OR unserialize($setting, ['allowed_classes' => false])
 $setting = maybe_unserialize( $setting );
```

### 🟢 DESERIALIZE — `functions/gb-meta-fields.php:86` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/functions/gb-meta-fields.php
+++ b/functions/gb-meta-fields.php
@@ -86 +86 @@
+// FIX: json_decode($setting) OR unserialize($setting, ['allowed_classes' => false])
 $setting = maybe_unserialize( $setting );
```

### 🟢 DESERIALIZE — `functions/gb-meta-fields.php:99` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/functions/gb-meta-fields.php
+++ b/functions/gb-meta-fields.php
@@ -99 +99 @@
+// FIX: json_decode($setting) OR unserialize($setting, ['allowed_classes' => false])
 $setting = maybe_unserialize( $setting );
```

### 🟢 HEADER_INJECTION — `functions/gb-report-abuse.php:32` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/functions/gb-report-abuse.php
+++ b/functions/gb-report-abuse.php
@@ -32 +32 @@
+// FIX: strip CR/LF and sanitize before header( $storagecookie )
 @setcookie( $storagecookie, $cookie, ( time() + $cookie_lifetime ), COOKIEPATH, COOKIE_DOMAIN );
```

### 🟢 HEADER_INJECTION — `functions/gb-report-abuse.php:44` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/functions/gb-report-abuse.php
+++ b/functions/gb-report-abuse.php
@@ -44 +44 @@
+// FIX: strip CR/LF and sanitize before header( $storagecookie )
 @setcookie( $storagecookie, $cookie, ( time() + $cookie_lifetime ), COOKIEPATH, COOKIE_DOMAIN );
```

### 🔵 LFI — `admin/gb-page-import.php:504` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches fopen, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-import.php
+++ b/admin/gb-page-import.php
@@ -504 +504 @@
+						// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 						$handle = fopen($_FILES['start_import_gwolle_file']['tmp_name'], 'r');
```

### 🔵 XSS — `admin/gb-page-settings-add-on.php:69` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings-add-on.php
+++ b/admin/gb-page-settings-add-on.php
@@ -69 +69 @@
+		// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 		<form name="gwolle_gb_options" role="tabpanel" class="gwolle_gb_options gwolle_gb_form <?php if ($active_tab === 'gwolle_gb_form') { echo "active";} ?>" method="post" action="#">
```

### 🔵 XSS — `admin/gb-page-settings-add-on.php:74` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings-add-on.php
+++ b/admin/gb-page-settings-add-on.php
@@ -74 +74 @@
+		// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 		<form name="gwolle_gb_options" role="tabpanel" class="gwolle_gb_options gwolle_gb_reading <?php if ($active_tab === 'gwolle_gb_reading') { echo "active";} ?>" method="post" action="#">
```

### 🔵 XSS — `admin/gb-page-settings-add-on.php:79` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings-add-on.php
+++ b/admin/gb-page-settings-add-on.php
@@ -79 +79 @@
+		// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 		<form name="gwolle_gb_options" role="tabpanel" class="gwolle_gb_options gwolle_gb_social <?php if ($active_tab === 'gwolle_gb_social') { echo "active";} ?>" method="post" action="#">
```

### 🔵 XSS — `admin/gb-page-settings-add-on.php:84` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings-add-on.php
+++ b/admin/gb-page-settings-add-on.php
@@ -84 +84 @@
+		// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 		<form name="gwolle_gb_options" role="tabpanel" class="gwolle_gb_options gwolle_gb_starrating <?php if ($active_tab === 'gwolle_gb_starrating') { echo "active";} ?>" method="post" action="#">
```

### 🔵 XSS — `admin/gb-page-settings-add-on.php:89` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings-add-on.php
+++ b/admin/gb-page-settings-add-on.php
@@ -89 +89 @@
+		// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 		<form name="gwolle_gb_options" role="tabpanel" class="gwolle_gb_options gwolle_gb_misc <?php if ($active_tab === 'gwolle_gb_misc') { echo "active";} ?>" method="post" action="#">
```

### 🔵 XSS — `admin/gb-page-settings-add-on.php:94` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings-add-on.php
+++ b/admin/gb-page-settings-add-on.php
@@ -94 +94 @@
+		// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 		<form name="gwolle_gb_options" role="tabpanel" class="gwolle_gb_options gwolle_gb_strings <?php if ($active_tab === 'gwolle_gb_strings') { echo "active";} ?>" method="post" action="#">
```

### 🔵 XSS — `admin/gb-page-settings.php:55` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings.php
+++ b/admin/gb-page-settings.php
@@ -55 +55 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="#" role="tab" class="nav-tab <?php if ($active_tab === 'gwolle_gb_forms')     { echo "nav-tab-active";} ?>" rel="gwolle_gb_forms">
```

### 🔵 XSS — `admin/gb-page-settings.php:58` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings.php
+++ b/admin/gb-page-settings.php
@@ -58 +58 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="#" role="tab" class="nav-tab <?php if ($active_tab === 'gwolle_gb_reading')   { echo "nav-tab-active";} ?>" rel="gwolle_gb_reading">
```

### 🔵 XSS — `admin/gb-page-settings.php:61` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings.php
+++ b/admin/gb-page-settings.php
@@ -61 +61 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="#" role="tab" class="nav-tab <?php if ($active_tab === 'gwolle_gb_admin')     { echo "nav-tab-active";} ?>" rel="gwolle_gb_admin">
```

### 🔵 XSS — `admin/gb-page-settings.php:64` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings.php
+++ b/admin/gb-page-settings.php
@@ -64 +64 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="#" role="tab" class="nav-tab <?php if ($active_tab === 'gwolle_gb_antispam')  { echo "nav-tab-active";} ?>" rel="gwolle_gb_antispam">
```

### 🔵 XSS — `admin/gb-page-settings.php:67` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings.php
+++ b/admin/gb-page-settings.php
@@ -67 +67 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="#" role="tab" class="nav-tab <?php if ($active_tab === 'gwolle_gb_mail')      { echo "nav-tab-active";} ?>" rel="gwolle_gb_mail">
```

### 🔵 XSS — `admin/gb-page-settings.php:70` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings.php
+++ b/admin/gb-page-settings.php
@@ -70 +70 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="#" role="tab" class="nav-tab <?php if ($active_tab === 'gwolle_gb_debug')     { echo "nav-tab-active";} ?>" rel="gwolle_gb_debug">
```

### 🔵 XSS — `admin/gb-page-settings.php:74` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings.php
+++ b/admin/gb-page-settings.php
@@ -74 +74 @@
+				// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="#" role="tab" class="nav-tab <?php if ($active_tab === 'gwolle_gb_uninstall') { echo "nav-tab-active";} ?>" rel="gwolle_gb_uninstall">
```

### 🔵 XSS — `admin/gb-page-settings.php:80` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings.php
+++ b/admin/gb-page-settings.php
@@ -80 +80 @@
+		// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 		<form name="gwolle_gb_options" role="tabpanel" class="gwolle_gb_options gwolle-gb-options gwolle_gb_forms gwolle-gb-forms <?php if ($active_tab === 'gwolle_gb_forms') { echo "active";} ?>" method="post" action="#">
```

### 🔵 XSS — `admin/gb-page-settings.php:85` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings.php
+++ b/admin/gb-page-settings.php
@@ -85 +85 @@
+		// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 		<form name="gwolle_gb_options" role="tabpanel" class="gwolle_gb_options gwolle-gb-options gwolle_gb_reading gwolle-gb-reading <?php if ($active_tab === 'gwolle_gb_reading') { echo "active";} ?>" method="post" action="#">
```

### 🔵 XSS — `admin/gb-page-settings.php:90` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings.php
+++ b/admin/gb-page-settings.php
@@ -90 +90 @@
+		// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 		<form name="gwolle_gb_options" role="tabpanel" class="gwolle_gb_options gwolle-gb-options gwolle_gb_admin gwolle-gb-admin <?php if ($active_tab === 'gwolle_gb_admin') { echo "active";} ?>" method="post" action="#">
```

### 🔵 XSS — `admin/gb-page-settings.php:95` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings.php
+++ b/admin/gb-page-settings.php
@@ -95 +95 @@
+		// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 		<form name="gwolle_gb_options" role="tabpanel" class="gwolle_gb_options gwolle-gb-options gwolle_gb_antispam gwolle-gb-antispam <?php if ($active_tab === 'gwolle_gb_antispam') { echo "active";} ?>" method="post" action="#">
```

### 🔵 XSS — `admin/gb-page-settings.php:100` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings.php
+++ b/admin/gb-page-settings.php
@@ -100 +100 @@
+		// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 		<form name="gwolle_gb_options" role="tabpanel" class="gwolle_gb_options gwolle-gb-options gwolle_gb_mail gwolle-gb-mail <?php if ($active_tab === 'gwolle_gb_mail') { echo "active";} ?>" method="post" action="#">
```

### 🔵 XSS — `admin/gb-page-settings.php:105` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings.php
+++ b/admin/gb-page-settings.php
@@ -105 +105 @@
+		// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 		<form name="gwolle_gb_options" role="tabpanel" class="gwolle_gb_options gwolle-gb-options gwolle_gb_debug gwolle-gb-debug <?php if ($active_tab === 'gwolle_gb_debug') { echo "active";} ?>" method="post" action="#">
```

### 🔵 XSS — `admin/gb-page-settings.php:111` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings.php
+++ b/admin/gb-page-settings.php
@@ -111 +111 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<form name="gwolle_gb_options" role="tabpanel" class="gwolle_gb_options gwolle-gb-options gwolle_gb_uninstall gwolle-gb-uninstall <?php if ($active_tab === 'gwolle_gb_uninstall') { echo "active";} ?>" method="post" action="#">
```

### 🔵 XSS — `frontend/gb-ajax-admin-reply.php:200` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/frontend/gb-ajax-admin-reply.php
+++ b/frontend/gb-ajax-admin-reply.php
@@ -200 +200 @@
+		// FIX: esc_html( $admin_reply )   /* or esc_attr / wp_kses_post depending on context */
 		echo $admin_reply;
```

## Cross-verified false positives

### ⚫ DESERIALIZE — `admin/tabs-add-on/gb-readingtab.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/admin/tabs-add-on/gb-readingtab.php
+++ b/admin/tabs-add-on/gb-readingtab.php
@@ -35 +35 @@
+// FIX: json_decode($reading) OR unserialize($reading, ['allowed_classes' => false])
 $reading = maybe_unserialize( $reading );
```

### ⚫ DESERIALIZE — `admin/tabs-add-on/gb-readingtab.php:84` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/admin/tabs-add-on/gb-readingtab.php
+++ b/admin/tabs-add-on/gb-readingtab.php
@@ -84 +84 @@
+// FIX: json_decode($widget) OR unserialize($widget, ['allowed_classes' => false])
 $widget = maybe_unserialize( $widget );
```

### ⚫ XSS — `admin/gb-page-entries.php:194` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-entries.php
+++ b/admin/gb-page-entries.php
@@ -194 +194 @@
+			// FIX: esc_html( $show )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="show" value="<?php echo esc_attr( $show ); ?>">
```

### ⚫ XSS — `admin/gb-page-settings-add-on.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings-add-on.php
+++ b/admin/gb-page-settings-add-on.php
@@ -61 +61 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="#" role="tab" class="nav-tab <?php if ($active_tab === 'gwolle_gb_form')       { echo "nav-tab-active";} ?>" rel="gwolle_gb_form"><?php /* translators: Settings page tab */ esc_html_e('Form Fields', 'gwolle-gb'); ?></a>
```

### ⚫ XSS — `admin/gb-page-settings-add-on.php:62` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings-add-on.php
+++ b/admin/gb-page-settings-add-on.php
@@ -62 +62 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="#" role="tab" class="nav-tab <?php if ($active_tab === 'gwolle_gb_reading')    { echo "nav-tab-active";} ?>" rel="gwolle_gb_reading"><?php /* translators: Settings page tab */ esc_html_e('Reading Fields', 'gwolle-gb'); ?></a>
```

### ⚫ XSS — `admin/gb-page-settings-add-on.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings-add-on.php
+++ b/admin/gb-page-settings-add-on.php
@@ -63 +63 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="#" role="tab" class="nav-tab <?php if ($active_tab === 'gwolle_gb_social')     { echo "nav-tab-active";} ?>" rel="gwolle_gb_social"><?php /* translators: Settings page tab */ esc_html_e('Social Media', 'gwolle-gb'); ?></a>
```

### ⚫ XSS — `admin/gb-page-settings-add-on.php:64` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings-add-on.php
+++ b/admin/gb-page-settings-add-on.php
@@ -64 +64 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="#" role="tab" class="nav-tab <?php if ($active_tab === 'gwolle_gb_starrating') { echo "nav-tab-active";} ?>" rel="gwolle_gb_starrating"><?php /* translators: Settings page tab */ esc_html_e('Star Rating', 'gwolle-gb'); ?></a>
```

### ⚫ XSS — `admin/gb-page-settings-add-on.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings-add-on.php
+++ b/admin/gb-page-settings-add-on.php
@@ -65 +65 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="#" role="tab" class="nav-tab <?php if ($active_tab === 'gwolle_gb_misc')       { echo "nav-tab-active";} ?>" rel="gwolle_gb_misc"><?php /* translators: Settings page tab */ esc_html_e('Miscellaneous', 'gwolle-gb'); ?></a>
```

### ⚫ XSS — `admin/gb-page-settings-add-on.php:66` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/gb-page-settings-add-on.php
+++ b/admin/gb-page-settings-add-on.php
@@ -66 +66 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="#" role="tab" class="nav-tab <?php if ($active_tab === 'gwolle_gb_strings')    { echo "nav-tab-active";} ?>" rel="gwolle_gb_strings"><?php /* translators: Settings page tab */ esc_html_e('Strings', 'gwolle-gb'); ?></a>
```

---

```
======================================
Round Summary

Target:          gwolle-gb
Version:         5.0.2
Finding:         deserialize via maybe_unserialize
Status:          likely_true_positive_dataflow
Candidates:      32  FalsePositives(x-verified): 9
Root Cause:      $reading = maybe_unserialize( $reading );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
