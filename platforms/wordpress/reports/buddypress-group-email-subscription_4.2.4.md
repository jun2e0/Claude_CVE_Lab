# Vulnerability Scan Report — `buddypress-group-email-subscription` v4.2.4

- Generated: 2026-08-12 22:32:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8265fb405d60c6f9f79d21e49a496adb988778e785e826bc190e4c9b91e834ef`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `bp-activity-subscription-digest.php:892` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $day)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/bp-activity-subscription-digest.php
+++ b/bp-activity-subscription-digest.php
@@ -892 +892 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'ass_weekly_digest', $day );
```

### 🔶 PHP_OBJECT_INJECTION — `bp-activity-subscription-digest.php:892` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=ass_weekly_digest, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `bp-activity-subscription-functions.php:1921` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ass_group_ajax_callback is [NO-GUARD | HIGH] with guard=wp_ajax_ass_group_ajax and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `bp-activity-subscription-functions.php:1931` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-activity-subscription-functions.php
+++ b/bp-activity-subscription-functions.php
@@ -1931 +1931 @@
+	// FIX: esc_html( $action )   /* or esc_attr / wp_kses_post depending on context */
 	echo esc_html( $action );
```

### ⚫ XSS — `bp-activity-subscription-functions.php:2548` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-activity-subscription-functions.php
+++ b/bp-activity-subscription-functions.php
@@ -2548 +2548 @@
+			// FIX: esc_html( $group )   /* or esc_attr / wp_kses_post depending on context */
 			<p><?php printf( esc_html__( 'Do you really want to unsubscribe from all notifications for the group, %s?', 'buddypress-group-email-subscription' ), '<a href="' . esc_url( bp_get_group_url( $group ) ) . '">' . esc_html( bp_get_group_name( $group ) ) . '</a>' ); ?></p>
```

### ⚫ XSS — `bp-activity-subscription-functions.php:2551` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bp-activity-subscription-functions.php
+++ b/bp-activity-subscription-functions.php
@@ -2551 +2551 @@
+				// FIX: esc_html( $_GET['group'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="group_id" value="<?php echo (int) $_GET['group']; ?>" />
```

---

```
======================================
Round Summary

Target:          buddypress-group-email-subscription
Version:         4.2.4
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 3
Root Cause:      update_option( 'ass_weekly_digest', $day );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
