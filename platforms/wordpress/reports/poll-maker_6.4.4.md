# Vulnerability Scan Report — `poll-maker` v6.4.4

- Generated: 2026-07-25 05:12:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3cb09cc92063807807c466b502bf135ba742254649ae8bcc748c08d4b551c8a2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 12 |

## Findings (candidates / confirmed)

### 🟠 SQLI — `includes/lists/class-poll-maker-each-results-poll-list-table.php:65` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/lists/class-poll-maker-each-results-poll-list-table.php
+++ b/includes/lists/class-poll-maker-each-results-poll-list-table.php
@@ -65 +65 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_results($sql, 'ARRAY_A');
```

### 🟡 LFI — `admin/class-poll-maker-ays-admin.php:1013` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-poll-maker-ays-admin.php
+++ b/admin/class-poll-maker-ays-admin.php
@@ -1013 +1013 @@
+// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 $json    = isset($user_ip) && $user_ip != '' ? json_decode(file_get_contents("http://ipinfo.io/{$user_ip}/json")) : null;
```

### 🟡 XSS — `includes/lists/class-poll-maker-each-results-poll-list-table.php:529` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/lists/class-poll-maker-each-results-poll-list-table.php
+++ b/includes/lists/class-poll-maker-each-results-poll-list-table.php
@@ -529 +529 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 echo $id . "<br>";
```

### 🟡 XSS — `includes/lists/class-poll-maker-results-list-table.php:446` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/lists/class-poll-maker-results-list-table.php
+++ b/includes/lists/class-poll-maker-results-list-table.php
@@ -446 +446 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 echo $id . "<br>";
```

### 🟢 OPEN_REDIRECT — `includes/lists/class-poll-maker-results-list-table.php:533` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/lists/class-poll-maker-results-list-table.php
+++ b/includes/lists/class-poll-maker-results-list-table.php
@@ -533 +533 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $new_url, home_url() ) )
 wp_redirect($new_url);
```

### 🟢 XSS — `includes/lists/class-poll-maker-results-list-table.php:536` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/lists/class-poll-maker-results-list-table.php
+++ b/includes/lists/class-poll-maker-results-list-table.php
@@ -536 +536 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo $content;
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `admin/partials/poll-maker-ays-polls-actions.php:334` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/poll-maker-ays-polls-actions.php
+++ b/admin/partials/poll-maker-ays-polls-actions.php
@@ -334 +334 @@
+    // FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
     wp_redirect( $url );
```

### ⚫ XSS — `admin/partials/categories/poll-maker-ays-categories-display.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/categories/poll-maker-ays-categories-display.php
+++ b/admin/partials/categories/poll-maker-ays-categories-display.php
@@ -19 +19 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo sprintf('<a href="?page=%s&action=%s" class="page-title-action button-primary ays-poll-add-new-cat-button ays-poll-add-new-button-new-design"> %s ' .esc_html__('Add New', "poll-maker") . '</a>', esc_attr($_REQUEST['page']), 'add', wp_kses_post($plus_icon_svg));
```

### ⚫ XSS — `admin/partials/categories/poll-maker-ays-categories-display.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/categories/poll-maker-ays-categories-display.php
+++ b/admin/partials/categories/poll-maker-ays-categories-display.php
@@ -41 +41 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo sprintf('<a href="?page=%s&action=%s" class="page-title-action button-primary ays-poll-add-new-cat-button ays-poll-add-new-button-new-design"> %s ' .esc_html__('Add New', "poll-maker") . '</a>', esc_attr($_REQUEST['page']), 'add', wp_kses_post($plus_icon_svg));
```

### ⚫ XSS — `admin/partials/poll-maker-ays-admin-display.php:43` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/poll-maker-ays-admin-display.php
+++ b/admin/partials/poll-maker-ays-admin-display.php
@@ -43 +43 @@
+                // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo sprintf('<a href="?page=%s&action=%s" class="page-title-action button-primary ays-poll-add-new-button ays-poll-add-new-button-new-design"> %s ' .esc_html__('Add New', "poll-maker") . '</a>', esc_attr($_REQUEST['page']), 'add', wp_kses_post($plus_icon_svg));
```

### ⚫ XSS — `admin/partials/poll-maker-ays-admin-display.php:185` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/poll-maker-ays-admin-display.php
+++ b/admin/partials/poll-maker-ays-admin-display.php
@@ -185 +185 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             <?php echo sprintf( '<a href="?page=%s&action=%s" class="ays-poll-add-new-button-video  ays-poll-add-new-button-new-design"> %s ' .esc_html__('Add New', "poll-maker") . '</a>', esc_attr( $_REQUEST['page'] ), 'add', wp_kses_post($plus_icon_svg));?>
```

### ⚫ XSS — `admin/partials/poll-maker-ays-admin-display.php:201` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/poll-maker-ays-admin-display.php
+++ b/admin/partials/poll-maker-ays-admin-display.php
@@ -201 +201 @@
+                // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
                 <?php echo sprintf( '<a href="?page=%s&action=%s" class="ays-poll-add-new-button-video  ays-poll-add-new-button-new-design"> %s ' .esc_html__('Add New', "poll-maker") . '</a>', esc_attr( $_REQUEST['page'] ), 'add', wp_kses_post($plus_icon_svg));?>
```

### ⚫ XSS — `admin/partials/results/poll-maker-ays-each-results-display.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/results/poll-maker-ays-each-results-display.php
+++ b/admin/partials/results/poll-maker-ays-each-results-display.php
@@ -50 +50 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo sprintf('<a href="?page=%s" class="forArrow"><img src="' . esc_url(POLL_MAKER_AYS_ADMIN_URL) . '/images/icons/arrow-left.svg"></a>', esc_attr(rtrim($_REQUEST['page'], '-each')));
```

### ⚫ XSS — `admin/partials/results/poll-maker-ays-each-results-display.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/results/poll-maker-ays-each-results-display.php
+++ b/admin/partials/results/poll-maker-ays-each-results-display.php
@@ -51 +51 @@
+            // FIX: esc_html( $_GET['title'] )   /* or esc_attr / wp_kses_post depending on context */
             echo esc_html(stripslashes($_GET['title']));
```

### ⚫ XSS — `admin/partials/settings/poll-maker-settings.php:351` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/settings/poll-maker-settings.php
+++ b/admin/partials/settings/poll-maker-settings.php
@@ -351 +351 @@
+                                // FIX: esc_html( $_GET['mcount'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <?php echo esc_html__("Results up to a", "poll-maker") . " " . sanitize_text_field($_GET['mcount']) . " " .esc_html__("month ago deleted successfully.", "poll-maker"); ?>
```

### ⚫ XSS — `includes/lists/class-poll-maker-polls-list-table.php:136` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/lists/class-poll-maker-polls-list-table.php
+++ b/includes/lists/class-poll-maker-polls-list-table.php
@@ -136 +136 @@
+		// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="?page=<?php echo esc_attr( $_REQUEST['page'] ); ?>" class="button actions_style"><?php echo esc_html__( "Clear filters", "poll-maker" ); ?></a>
```

### ⚫ SQLI — `public/class-poll-maker-ays-public.php:3687` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/class-poll-maker-ays-public.php
+++ b/public/class-poll-maker-ays-public.php
@@ -3687 +3687 @@
+							// FIX: $wpdb->prepare( "... WHERE col = %s", $already_voted )   /* never interpolate raw */
 							$already_voted = $wpdb->get_var($wpdb->prepare(
```

### ⚫ SQLI — `public/class-poll-maker-ays-public.php:3699` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/class-poll-maker-ays-public.php
+++ b/public/class-poll-maker-ays-public.php
@@ -3699 +3699 @@
+							// FIX: $wpdb->prepare( "... WHERE col = %s", $already_voted )   /* never interpolate raw */
 							$already_voted = $wpdb->get_var($wpdb->prepare(
```

---

```
======================================
Round Summary

Target:          poll-maker
Version:         6.4.4
Finding:         sqli via wpdb->get_results
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 12
Root Cause:      $result = $wpdb->get_results($sql, 'ARRAY_A');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
