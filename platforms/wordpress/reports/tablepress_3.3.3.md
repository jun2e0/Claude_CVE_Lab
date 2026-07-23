# Vulnerability Scan Report — `tablepress` v3.3.3

- Generated: 2026-07-23 00:35:58Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `5830d8e16e92d4237c1528aca11c02bc5d90da7b9a25384f287fa0cffd55a0c8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 8 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟢 LFI — `classes/class-tablepress.php:202` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/classes/class-tablepress.php
+++ b/classes/class-tablepress.php
@@ -202 +202 @@
+// FIX: use an allowlist; validate_file($full_path) and restrict to a known base dir
 require_once $full_path;
```

### 🟢 OPEN_REDIRECT — `classes/class-tablepress.php:783` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [interprocedural (param $params)]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/classes/class-tablepress.php
+++ b/classes/class-tablepress.php
@@ -783 +783 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirect, home_url() ) )
 wp_redirect( $redirect );
```

### 🟢 OPEN_REDIRECT — `controllers/controller-admin.php:842` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/controllers/controller-admin.php
+++ b/controllers/controller-admin.php
@@ -842 +842 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $sendback, home_url() ) )
 wp_redirect( $sendback );
```

### 🟢 LFI — `controllers/controller-admin.php:1122` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/controllers/controller-admin.php
+++ b/controllers/controller-admin.php
@@ -1122 +1122 @@
+// FIX: use an allowlist; validate_file($download_data) and restrict to a known base dir
 $download_data = file_get_contents( $full_filename );
```

### 🟢 HEADER_INJECTION — `controllers/controller-admin.php:1138` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/controllers/controller-admin.php
+++ b/controllers/controller-admin.php
@@ -1138 +1138 @@
+// FIX: strip CR/LF and sanitize before header( $download_data )
 header( 'Content-Length: ' . strlen( $download_data ) );
```

### 🟢 XSS — `controllers/controller-admin.php:1143` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/controllers/controller-admin.php
+++ b/controllers/controller-admin.php
@@ -1143 +1143 @@
+// FIX: esc_html( $download_data )   /* or esc_attr / wp_kses_post depending on context */
 echo $download_data;
```

### 🟢 OPEN_REDIRECT — `controllers/controller-admin.php:1298` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/controllers/controller-admin.php
+++ b/controllers/controller-admin.php
@@ -1298 +1298 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $sendback, home_url() ) )
 wp_redirect( $sendback );
```

### 🟢 OPEN_REDIRECT — `controllers/controller-admin.php:1340` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/controllers/controller-admin.php
+++ b/controllers/controller-admin.php
@@ -1340 +1340 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $sendback, home_url() ) )
 wp_redirect( $sendback );
```

### 🔵 PATH_TRAVERSAL — `controllers/controller-admin.php:793` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/controllers/controller-admin.php
+++ b/controllers/controller-admin.php
@@ -793 +793 @@
+						// FIX: sanitize_file_name( basename( $copy_table_id ) ) + base-dir containment check
 						$copy_table_id = TablePress::$model_table->copy( $table_id );
```

### 🔵 PATH_TRAVERSAL — `controllers/controller-admin.php:1323` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches copy, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/controllers/controller-admin.php
+++ b/controllers/controller-admin.php
@@ -1323 +1323 @@
+		// FIX: sanitize_file_name( basename( $copy_table_id ) ) + base-dir containment check
 		$copy_table_id = TablePress::$model_table->copy( $table_id );
```

## Cross-verified false positives

### ⚫ XSS — `libraries/freemius/includes/class-freemius.php:25444` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/libraries/freemius/includes/class-freemius.php
+++ b/libraries/freemius/includes/class-freemius.php
@@ -25444 +25444 @@
+			// FIX: esc_html( $tabs_html )   /* or esc_attr / wp_kses_post depending on context */
 			echo substr( trim( $tabs_html ), 0, - 6 );
```

### ⚫ XSS — `libraries/freemius/templates/contact.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/libraries/freemius/templates/contact.php
+++ b/libraries/freemius/templates/contact.php
@@ -82 +82 @@
+					// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 					src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

### ⚫ XSS — `views/view-editor_button_thickbox.php:124` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/view-editor_button_thickbox.php
+++ b/views/view-editor_button_thickbox.php
@@ -124 +124 @@
+			// FIX: esc_html( $_GET['s'] )   /* or esc_attr / wp_kses_post depending on context */
 			printf( '<span class="subtitle">' . __( 'Search results for &#8220;%s&#8221;', 'tablepress' ) . '</span>', esc_html( wp_unslash( $_GET['s'] ) ) );
```

### ⚫ XSS — `views/view-list.php:378` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/view-list.php
+++ b/views/view-list.php
@@ -378 +378 @@
+			// FIX: esc_html( $_GET['s'] )   /* or esc_attr / wp_kses_post depending on context */
 			printf( '<span class="subtitle">' . __( 'Search results for &#8220;%s&#8221;', 'tablepress' ) . '</span>', esc_html( wp_unslash( $_GET['s'] ) ) );
```

### ⚫ XSS — `views/view-list.php:384` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/view-list.php
+++ b/views/view-list.php
@@ -384 +384 @@
+			// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="page" value="' . esc_attr( $_GET['page'] ) . '">' . "\n";
```

---

```
======================================
Round Summary

Target:          tablepress
Version:         3.3.3
Finding:         lfi via include/require
Status:          likely_true_positive_dataflow
Candidates:      10  FalsePositives(x-verified): 5
Root Cause:      require_once $full_path;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
