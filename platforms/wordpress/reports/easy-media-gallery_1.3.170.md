# Vulnerability Scan Report — `easy-media-gallery` v1.3.170

- Generated: 2026-07-24 18:26:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f519e3e2d3b536b9b809b6076c6c99bf720a9558d7aba3f106cab726293bec03`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 5 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/emg-settings.php:340` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/emg-settings.php
+++ b/includes/emg-settings.php
@@ -340 +340 @@
+// FIX: esc_html( $_REQUEST['saved'] )   /* or esc_attr / wp_kses_post depending on context */
 if ( isset( $_REQUEST['saved'] ) ) { echo '<script type="text/javascript">
```

### 🟠 XSS — `includes/emg-settings.php:347` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/emg-settings.php
+++ b/includes/emg-settings.php
@@ -347 +347 @@
+// FIX: esc_html( $_REQUEST['reset'] )   /* or esc_attr / wp_kses_post depending on context */
 if ( isset( $_REQUEST['reset'] ) ) { echo '<script type="text/javascript">
```

### 🟢 XSS — `includes/functions/functions.php:537` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/functions/functions.php
+++ b/includes/functions/functions.php
@@ -537 +537 @@
+// FIX: esc_html( $allimgdata )   /* or esc_attr / wp_kses_post depending on context */
 echo implode( ',', $allimgdata );
```

### 🟢 XSS — `includes/functions/functions.php:542` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/functions/functions.php
+++ b/includes/functions/functions.php
@@ -542 +542 @@
+// FIX: esc_html( $allimgdata )   /* or esc_attr / wp_kses_post depending on context */
 echo implode( ',', $allimgdata );
```

### ⚪ XSS — `easy-media-gallery.php:541` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/easy-media-gallery.php
+++ b/easy-media-gallery.php
@@ -541 +541 @@
+            // FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
             echo $order;
```

### 🟣 BROKEN_ACCESS_CONTROL — `easy-media-gallery.php:95` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easymedia_sort`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax easmedia_save_easymedia_sorted_order() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/functions/functions.php:138` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:emg_get_data_slider_ajax`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler emg_get_data_slider_ajax() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['medialoader'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/functions/functions.php:1251` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:emg_enable_auto_update`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax emg_enable_auto_update() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/functions/functions.php:1717` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:emg_get_aff_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax emg_get_aff_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/functions/functions.php:1779` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:emg_hide_block_notify`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax emg_hide_block_notify() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/pages/emg-welcome.php:994` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/pages/emg-welcome.php
+++ b/includes/pages/emg-welcome.php
@@ -994 +994 @@
+			// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab <?php echo $selected == 'emg-whats-new' ? 'nav-tab-active' : ''; ?>" href="<?php echo esc_url( admin_url( add_query_arg( array( 'page' => 'emg-whats-new' ), 'edit.php?post_type=easymediagallery' ) ) ); ?>">
```

### ⚫ XSS — `includes/pages/emg-welcome.php:997` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/pages/emg-welcome.php
+++ b/includes/pages/emg-welcome.php
@@ -997 +997 @@
+			// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab <?php echo $selected == 'emg-getting-started' ? 'nav-tab-active' : ''; ?>" href="<?php echo esc_url( admin_url( add_query_arg( array( 'page' => 'emg-getting-started' ), 'edit.php?post_type=easymediagallery' ) ) ); ?>">
```

### ⚫ XSS — `includes/pages/emg-welcome.php:1001` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/pages/emg-welcome.php
+++ b/includes/pages/emg-welcome.php
@@ -1001 +1001 @@
+			// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 			<!--<a class="nav-tab <?php //echo $selected == 'emg-addons' ? 'nav-tab-active' : ''; ?>" href="<?php //echo esc_url( admin_url( add_query_arg( array( 'page' => 'emg-addons' ), 'edit.php?post_type=easymediagallery' ) ) ); ?>">
```

### ⚫ XSS — `includes/pages/emg-welcome.php:1005` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/pages/emg-welcome.php
+++ b/includes/pages/emg-welcome.php
@@ -1005 +1005 @@
+			// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab <?php echo $selected == 'emg-free-themes' ? 'nav-tab-active' : ''; ?>" href="<?php echo esc_url( admin_url( add_query_arg( array( 'page' => 'emg-free-themes' ), 'edit.php?post_type=easymediagallery' ) ) ); ?>">
```

### ⚫ XSS — `includes/pages/emg-welcome.php:1009` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/pages/emg-welcome.php
+++ b/includes/pages/emg-welcome.php
@@ -1009 +1009 @@
+			// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab <?php echo $selected == 'emg-free-plugins' ? 'nav-tab-active' : ''; ?>" href="<?php echo esc_url( admin_url( add_query_arg( array( 'page' => 'emg-free-plugins' ), 'edit.php?post_type=easymediagallery' ) ) ); ?>">
```

### ⚫ XSS — `includes/pages/emg-welcome.php:1013` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/pages/emg-welcome.php
+++ b/includes/pages/emg-welcome.php
@@ -1013 +1013 @@
+			// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab <?php echo $selected == 'emg-premium-plugins' ? 'nav-tab-active' : ''; ?>" href="<?php echo esc_url( admin_url( add_query_arg( array( 'page' => 'emg-premium-plugins' ), 'edit.php?post_type=easymediagallery' ) ) ); ?>">
```

### ⚫ XSS — `includes/pages/emg-welcome.php:1017` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/pages/emg-welcome.php
+++ b/includes/pages/emg-welcome.php
@@ -1017 +1017 @@
+			// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab <?php echo $selected == 'emg-demo' ? 'nav-tab-active' : ''; ?>" href="<?php echo esc_url( admin_url( add_query_arg( array( 'page' => 'emg-demo' ), 'edit.php?post_type=easymediagallery' ) ) ); ?>">
```

### ⚫ XSS — `includes/pages/emg-welcome.php:1021` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/pages/emg-welcome.php
+++ b/includes/pages/emg-welcome.php
@@ -1021 +1021 @@
+			// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab <?php echo $selected == 'emg-earn-xtra-money' ? 'nav-tab-active' : ''; ?>" href="<?php echo esc_url( admin_url( add_query_arg( array( 'page' => 'emg-earn-xtra-money' ), 'edit.php?post_type=easymediagallery' ) ) ); ?>">
```

---

```
======================================
Round Summary

Target:          easy-media-gallery
Version:         1.3.170
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      10  FalsePositives(x-verified): 8
Root Cause:      if ( isset( $_REQUEST['saved'] ) ) { echo '<script type="text/javascript">
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
