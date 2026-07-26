# Vulnerability Scan Report — `sugar-calendar-lite` v3.12.1

- Generated: 2026-07-26 02:50:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b90ceb70d3f019b1ea9159f9ab097035282975e95286b70597fc794e9375ffad`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/common/Features/EventTicketing/includes/front-end/print.php:23` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/includes/common/Features/EventTicketing/includes/front-end/print.php
+++ b/includes/common/Features/EventTicketing/includes/front-end/print.php
@@ -23 +23 @@
+	// FIX: esc_html( $_GET['sc_et_action'] )   /* or esc_attr / wp_kses_post depending on context */
 	if ( empty( $_GET['sc_et_action'] ) || ( 'print' !== $_GET['sc_et_action'] ) ) {
```

### 🟠 RCE — `src/Admin/Events/Tables/Base.php:1532` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/src/Admin/Events/Tables/Base.php
+++ b/src/Admin/Events/Tables/Base.php
@@ -1532 +1532 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitize ) + allowlist
 			? call_user_func( $sanitize, $_REQUEST[ $var ] )
```

### 🟡 XSS — `includes/themes/legacy/ajax.php:53` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/themes/legacy/ajax.php
+++ b/includes/themes/legacy/ajax.php
@@ -53 +53 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo sc_get_events_calendar(
```

### 🟢 XSS — `includes/themes/legacy/calendar.php:209` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/themes/legacy/calendar.php
+++ b/includes/themes/legacy/calendar.php
@@ -209 +209 @@
+// FIX: esc_html( $calendar_func )   /* or esc_attr / wp_kses_post depending on context */
 echo call_user_func( $calendar_func, $display_time, $size, $category, $start_of_week, $timezone );
```

### 🟢 RCE — `includes/themes/legacy/calendar.php:209` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/themes/legacy/calendar.php
+++ b/includes/themes/legacy/calendar.php
@@ -209 +209 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $calendar_func ) + allowlist
 echo call_user_func( $calendar_func, $display_time, $size, $category, $start_of_week, $timezone );
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Connect.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sugar_calendar_connect_process`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler process() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Tools/Importers.php:69` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sc_admin_dismiss_migration_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_migration_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `src/Admin/Pages/ToolsExportTab.php:139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Pages/ToolsExportTab.php
+++ b/src/Admin/Pages/ToolsExportTab.php
@@ -139 +139 @@
+// FIX: esc_html( $export )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $export );
```

### ⚫ XSS — `includes/common/Features/EventTicketing/includes/admin/orders-list-table.php:257` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/common/Features/EventTicketing/includes/admin/orders-list-table.php
+++ b/includes/common/Features/EventTicketing/includes/admin/orders-list-table.php
@@ -257 +257 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `includes/common/Features/EventTicketing/includes/admin/orders-list-table.php:262` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/common/Features/EventTicketing/includes/admin/orders-list-table.php
+++ b/includes/common/Features/EventTicketing/includes/admin/orders-list-table.php
@@ -262 +262 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

### ⚫ XSS — `includes/common/Features/EventTicketing/includes/admin/tickets-list-table.php:237` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/common/Features/EventTicketing/includes/admin/tickets-list-table.php
+++ b/includes/common/Features/EventTicketing/includes/admin/tickets-list-table.php
@@ -237 +237 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `includes/common/Features/EventTicketing/includes/admin/tickets-list-table.php:241` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/common/Features/EventTicketing/includes/admin/tickets-list-table.php
+++ b/includes/common/Features/EventTicketing/includes/admin/tickets-list-table.php
@@ -241 +241 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

---

```
======================================
Round Summary

Target:          sugar-calendar-lite
Version:         3.12.1
Finding:         xss via print
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 5
Root Cause:      if ( empty( $_GET['sc_et_action'] ) || ( 'print' !== $_GET['sc_et_action'] ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
