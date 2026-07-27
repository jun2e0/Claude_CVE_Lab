# Vulnerability Scan Report — `zero-spam` v5.5.8

- Generated: 2026-07-27 11:21:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `805e409d2dcf3b4f87efa6c082040783b40f97664cc66b7b012feb524fabb748`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 4 |
| 🟢 likely_true_positive_dataflow | 4 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 10 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/rest/class-settingscontroller.php:90` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/rest/class-settingscontroller.php
+++ b/includes/rest/class-settingscontroller.php
@@ -90 +90 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include = $request->get_param( 'include' );
```

### 🟠 LFI — `includes/rest/class-settingscontroller.php:126` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/rest/class-settingscontroller.php
+++ b/includes/rest/class-settingscontroller.php
@@ -126 +126 @@
+				// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 				if ( 'sources' === $include ) {
```

### 🟡 SQLI — `core/admin/tables/class-blockedlocations.php:161` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/admin/tables/class-blockedlocations.php
+++ b/core/admin/tables/class-blockedlocations.php
@@ -161 +161 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 $data = ZeroSpam\Includes\DB::query( 'blocked', $query_args );
```

### 🟡 SQLI — `core/admin/tables/class-blockedlocations.php:170` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/admin/tables/class-blockedlocations.php
+++ b/core/admin/tables/class-blockedlocations.php
@@ -170 +170 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 $data        = ZeroSpam\Includes\DB::query( 'blocked', $query_args );
```

### 🟡 SQLI — `core/admin/tables/class-blockedtable.php:170` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/admin/tables/class-blockedtable.php
+++ b/core/admin/tables/class-blockedtable.php
@@ -170 +170 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 $data = ZeroSpam\Includes\DB::query( 'blocked', $query_args );
```

### 🟡 SQLI — `core/admin/tables/class-blockedtable.php:179` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/admin/tables/class-blockedtable.php
+++ b/core/admin/tables/class-blockedtable.php
@@ -179 +179 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 $data        = ZeroSpam\Includes\DB::query( 'blocked', $query_args );
```

### 🟢 XSS — `core/admin/class-settings.php:878` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/admin/class-settings.php
+++ b/core/admin/class-settings.php
@@ -878 +878 @@
+// FIX: esc_html( $subview )   /* or esc_attr / wp_kses_post depending on context */
 class="zerospam-dashboard__menu-link <?php echo ( 'documentation' === $subview ) ? 'zerospam-dashboard__menu-link--active' : ''; ?>">
```

### 🟢 XSS — `core/admin/class-settings.php:891` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/admin/class-settings.php
+++ b/core/admin/class-settings.php
@@ -891 +891 @@
+// FIX: esc_html( $subview )   /* or esc_attr / wp_kses_post depending on context */
 class="zerospam-dashboard__menu-link <?php echo ( 'settings' === $subview ) ? 'zerospam-dashboard__menu-link--active' : ''; ?>">
```

### 🟢 XSS — `core/admin/class-settings.php:921` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/admin/class-settings.php
+++ b/core/admin/class-settings.php
@@ -921 +921 @@
+// FIX: esc_html( $subview )   /* or esc_attr / wp_kses_post depending on context */
 class="zerospam-dashboard__menu-link <?php echo ( 'export' === $subview ) ? 'zerospam-dashboard__menu-link--active' : ''; ?>">
```

### 🟢 XSS — `core/admin/class-settings.php:934` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/admin/class-settings.php
+++ b/core/admin/class-settings.php
@@ -934 +934 @@
+// FIX: esc_html( $subview )   /* or esc_attr / wp_kses_post depending on context */
 class="zerospam-dashboard__menu-link <?php echo ( 'errors' === $subview ) ? 'zerospam-dashboard__menu-link--active' : ''; ?>">
```

### ⚪ XSS — `includes/admin/class-networksettingspage.php:375` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-networksettingspage.php
+++ b/includes/admin/class-networksettingspage.php
@@ -375 +375 @@
+											// FIX: esc_html( $locked )   /* or esc_attr / wp_kses_post depending on context */
 											<?php echo $locked ? '🔒' : '🔓'; ?>
```

## Cross-verified false positives

### ⚫ XSS — `core/admin/class-dashboard.php:215` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/class-dashboard.php
+++ b/core/admin/class-dashboard.php
@@ -215 +215 @@
+						// FIX: esc_html( $_REQUEST['zerospam-type'] )   /* or esc_attr / wp_kses_post depending on context */
 						<div class="zerospam-block zerospam-block--notice zerospam-block--<?php echo ! empty( $_REQUEST['zerospam-type'] ) ? esc_attr( $_REQUEST['zerospam-type'] ) : 'default'; ?>">
```

### ⚫ XSS — `core/admin/class-dashboard.php:217` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/class-dashboard.php
+++ b/core/admin/class-dashboard.php
@@ -217 +217 @@
+								// FIX: esc_html( $_REQUEST['zerospam-msg'] )   /* or esc_attr / wp_kses_post depending on context */
 								<?php echo sanitize_text_field( wp_unslash( $_REQUEST['zerospam-msg'] ) ); ?>
```

### ⚫ XSS — `core/admin/class-settings.php:949` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/class-settings.php
+++ b/core/admin/class-settings.php
@@ -949 +949 @@
+						// FIX: esc_html( $_REQUEST['zerospam-type'] )   /* or esc_attr / wp_kses_post depending on context */
 						<div class="zerospam-block zerospam-block--notice zerospam-block--<?php echo ! empty( $_REQUEST['zerospam-type'] ) ? esc_attr( sanitize_key( wp_unslash( $_REQUEST['zerospam-type'] ) ) ) : 'default'; ?>">
```

### ⚫ XSS — `core/admin/class-settings.php:951` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/class-settings.php
+++ b/core/admin/class-settings.php
@@ -951 +951 @@
+								// FIX: esc_html( $_REQUEST['zerospam-msg'] )   /* or esc_attr / wp_kses_post depending on context */
 								<?php echo esc_html( sanitize_text_field( wp_unslash( $_REQUEST['zerospam-msg'] ) ) ); ?>
```

### ⚫ XSS — `includes/admin/class-networksettingspage.php:374` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-networksettingspage.php
+++ b/includes/admin/class-networksettingspage.php
@@ -374 +374 @@
+										// FIX: esc_html( $locked )   /* or esc_attr / wp_kses_post depending on context */
 										<button type="button" class="button button-small toggle-lock" data-locked="<?php echo $locked ? '1' : '0'; ?>" title="<?php echo $locked ? esc_attr__( 'Unlock to let sites customize', 'zero-spam' ) : esc_attr__( 'Lock to enforce on all sites', 'zero-spam' ); ?>">
```

### ⚫ XSS — `includes/admin/class-networksettingspage.php:475` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-networksettingspage.php
+++ b/includes/admin/class-networksettingspage.php
@@ -475 +475 @@
+					// FIX: esc_html( $placeholder )   /* or esc_attr / wp_kses_post depending on context */
 					placeholder="<?php echo esc_attr( $placeholder ); ?>"><?php echo esc_textarea( $value ); ?></textarea>
```

### ⚫ XSS — `includes/admin/class-networksettingspage.php:485` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-networksettingspage.php
+++ b/includes/admin/class-networksettingspage.php
@@ -485 +485 @@
-					value="<?php echo esc_attr( $value ); ?>" 
+					// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
+					value="<?php echo esc_attr( $value ); ?>"
```

### ⚫ XSS — `includes/admin/class-networksettingspage.php:497` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-networksettingspage.php
+++ b/includes/admin/class-networksettingspage.php
@@ -497 +497 @@
-					value="<?php echo esc_attr( $value ); ?>" 
+					// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
+					value="<?php echo esc_attr( $value ); ?>"
```

### ⚫ XSS — `includes/admin/class-networksettingspage.php:510` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-networksettingspage.php
+++ b/includes/admin/class-networksettingspage.php
@@ -510 +510 @@
-					value="<?php echo esc_attr( $value ); ?>" 
+					// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
+					value="<?php echo esc_attr( $value ); ?>"
```

### ⚫ XSS — `includes/templates/admin-block-ip.php:28` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/templates/admin-block-ip.php
+++ b/includes/templates/admin-block-ip.php
@@ -28 +28 @@
+					// FIX: esc_html( $_REQUEST['ip'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo esc_attr( $_REQUEST['ip'] );
```

---

```
======================================
Round Summary

Target:          zero-spam
Version:         5.5.8
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 10
Root Cause:      $include = $request->get_param( 'include' );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
