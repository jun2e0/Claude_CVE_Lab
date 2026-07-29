# Vulnerability Scan Report — `wpdatatables` v6.5.1.3

- Generated: 2026-07-29 07:10:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ce5b0ae66732a8e3888ee9c3815f2b08112333646e432d8bf23fed6c4a41185d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 6 |
| ⚫ likely_false_positive | 15 |

## Findings (candidates / confirmed)

### 🟡 XSS — `controllers/wdt_admin_ajax_actions.php:254` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/wdt_admin_ajax_actions.php
+++ b/controllers/wdt_admin_ajax_actions.php
@@ -254 +254 @@
+// FIX: esc_html( $newTableId )   /* or esc_attr / wp_kses_post depending on context */
 echo admin_url('admin.php?page=wpdatatables-constructor&source&simple&table_id=' . $newTableId);
```

### 🟡 XSS — `lib/matthiasmullie/minify/bin/minifycss:41` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/matthiasmullie/minify/bin/minifycss
+++ b/lib/matthiasmullie/minify/bin/minifycss
@@ -41 +41 @@
+// FIX: esc_html( $minifier )   /* or esc_attr / wp_kses_post depending on context */
 echo $minifier->minify();
```

### 🟡 XSS — `lib/matthiasmullie/minify/bin/minifyjs:41` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/matthiasmullie/minify/bin/minifyjs
+++ b/lib/matthiasmullie/minify/bin/minifyjs
@@ -41 +41 @@
+// FIX: esc_html( $minifier )   /* or esc_attr / wp_kses_post depending on context */
 echo $minifier->minify();
```

### 🟢 SQLI — `source/class.wdtconfigcontroller.php:231` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $tableId)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/source/class.wdtconfigcontroller.php
+++ b/source/class.wdtconfigcontroller.php
@@ -231 +231 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $columns )   /* never interpolate raw */
 $columns = $wpdb->get_results($columnsQuery);
```

### 🟣 BROKEN_ACCESS_CONTROL — `controllers/wdt_functions.php:407` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wdtHideRating`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wdtHideRating() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `controllers/wdt_functions.php:419` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wdt_remove_forminator_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wdtRemoveForminatorNotice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `controllers/wdt_functions.php:430` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wdt_remove_promo_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wdtRemovePromoNotice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `controllers/wdt_functions.php:441` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wdt_remove_bundles_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wdtRemoveBundlesNotice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `controllers/wdt_functions.php:514` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wdtHideSimpleTableAlert`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wdtHideSimpleTableAlert() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `controllers/wdt_functions.php:527` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wdtTempHideRating`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wpdtTempHideRatingDiv() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `source/class.wpdatatable.php:3047` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $tableId)]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/source/class.wpdatatable.php
+++ b/source/class.wpdatatable.php
@@ -3047 +3047 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("DROP TABLE {$table->mysql_table_name}");
```

### ⚫ XSS — `source/class.wdtbrowsechartstable.php:567` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/source/class.wdtbrowsechartstable.php
+++ b/source/class.wdtbrowsechartstable.php
@@ -567 +567 @@
+            // FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="orderby" value="' . esc_attr($_REQUEST['orderby']) . '" />';
```

### ⚫ XSS — `source/class.wdtbrowsechartstable.php:569` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/source/class.wdtbrowsechartstable.php
+++ b/source/class.wdtbrowsechartstable.php
@@ -569 +569 @@
+            // FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="order" value="' . esc_attr($_REQUEST['order']) . '" />';
```

### ⚫ XSS — `source/class.wdtbrowsechartstable.php:571` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/source/class.wdtbrowsechartstable.php
+++ b/source/class.wdtbrowsechartstable.php
@@ -571 +571 @@
+            // FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="post_mime_type" value="' . esc_attr($_REQUEST['post_mime_type']) . '" />';
```

### ⚫ XSS — `source/class.wdtbrowsechartstable.php:573` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/source/class.wdtbrowsechartstable.php
+++ b/source/class.wdtbrowsechartstable.php
@@ -573 +573 @@
+            // FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="detached" value="' . esc_attr($_REQUEST['detached']) . '" />';
```

### ⚫ XSS — `source/class.wdtbrowsetable.php:522` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/source/class.wdtbrowsetable.php
+++ b/source/class.wdtbrowsetable.php
@@ -522 +522 @@
+            // FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="orderby" value="' . esc_attr($_REQUEST['orderby']) . '" />';
```

### ⚫ XSS — `source/class.wdtbrowsetable.php:524` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/source/class.wdtbrowsetable.php
+++ b/source/class.wdtbrowsetable.php
@@ -524 +524 @@
+            // FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="order" value="' . esc_attr($_REQUEST['order']) . '" />';
```

### ⚫ XSS — `source/class.wdtbrowsetable.php:526` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/source/class.wdtbrowsetable.php
+++ b/source/class.wdtbrowsetable.php
@@ -526 +526 @@
+            // FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="post_mime_type" value="' . esc_attr($_REQUEST['post_mime_type']) . '" />';
```

### ⚫ XSS — `source/class.wdtbrowsetable.php:528` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/source/class.wdtbrowsetable.php
+++ b/source/class.wdtbrowsetable.php
@@ -528 +528 @@
+            // FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="detached" value="' . esc_attr($_REQUEST['detached']) . '" />';
```

### ⚫ XSS — `source/class.wdtpermissionslisttable.php:329` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/source/class.wdtpermissionslisttable.php
+++ b/source/class.wdtpermissionslisttable.php
@@ -329 +329 @@
+            // FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="orderby" value="' . esc_attr($_REQUEST['orderby']) . '" />';
```

### ⚫ XSS — `source/class.wdtpermissionslisttable.php:331` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/source/class.wdtpermissionslisttable.php
+++ b/source/class.wdtpermissionslisttable.php
@@ -331 +331 @@
+            // FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="order" value="' . esc_attr($_REQUEST['order']) . '" />';
```

### ⚫ XSS — `source/class.wdtpermissionslisttable.php:333` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/source/class.wdtpermissionslisttable.php
+++ b/source/class.wdtpermissionslisttable.php
@@ -333 +333 @@
+            // FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="post_mime_type" value="' . esc_attr($_REQUEST['post_mime_type']) . '" />';
```

### ⚫ XSS — `source/class.wdtpermissionslisttable.php:335` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/source/class.wdtpermissionslisttable.php
+++ b/source/class.wdtpermissionslisttable.php
@@ -335 +335 @@
+            // FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="detached" value="' . esc_attr($_REQUEST['detached']) . '" />';
```

### ⚫ XSS — `templates/admin/table-settings/table_preview_block.inc.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin/table-settings/table_preview_block.inc.php
+++ b/templates/admin/table-settings/table_preview_block.inc.php
@@ -59 +59 @@
+                    // FIX: esc_html( $_GET['table_id'] )   /* or esc_attr / wp_kses_post depending on context */
                     <a href="<?php echo admin_url(isset($_GET['table_id']) ? 'admin.php?page=wpdatatables-constructor&source&table_id=' . (int)$_GET['table_id'] : ''); ?>"><?php esc_html_e('STANDARD', 'wpdatatables'); ?></a> |
```

### ⚫ XSS — `templates/admin/table-settings/table_preview_block.inc.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin/table-settings/table_preview_block.inc.php
+++ b/templates/admin/table-settings/table_preview_block.inc.php
@@ -63 +63 @@
+                    // FIX: esc_html( $_GET['table_id'] )   /* or esc_attr / wp_kses_post depending on context */
                     <a href="<?php echo admin_url(isset($_GET['table_id']) ? 'admin.php?page=wpdatatables-constructor&source&table_id=' . (int)$_GET['table_id'] . '&table_view=excel' : ''); ?>"><?php esc_html_e('EXCEL-LIKE', 'wpdatatables'); ?></a>
```

---

```
======================================
Round Summary

Target:          wpdatatables
Version:         6.5.1.3
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      10  FalsePositives(x-verified): 15
Root Cause:      echo admin_url('admin.php?page=wpdatatables-constructor&source&simple&table_id='
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
