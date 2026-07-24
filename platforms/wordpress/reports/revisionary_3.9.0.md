# Vulnerability Scan Report — `revisionary` v3.9.0

- Generated: 2026-07-24 06:40:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d4c2f50127c9f1527b8fc745e60624f4b6d9bdf288f0c219d3b9d439f7c93d0b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 20 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟢 XSS — `admin/class-list-table-archive.php:837` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-list-table-archive.php
+++ b/admin/class-list-table-archive.php
@@ -837 +837 @@
+// FIX: esc_html( $current_option )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php echo $current_option === '' ? 'selected' : '' ?>
```

### 🟢 XSS — `admin/class-list-table-archive.php:844` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-list-table-archive.php
+++ b/admin/class-list-table-archive.php
@@ -844 +844 @@
+// FIX: esc_html( $current_option )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php echo $current_option === $type ? 'selected' : '' ?>
```

### 🟢 XSS — `admin/class-list-table-archive.php:870` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-list-table-archive.php
+++ b/admin/class-list-table-archive.php
@@ -870 +870 @@
+// FIX: esc_html( $current_option )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php echo $current_option === '' ? 'selected' : '' ?>
```

### 🟢 XSS — `admin/class-list-table-archive.php:876` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-list-table-archive.php
+++ b/admin/class-list-table-archive.php
@@ -876 +876 @@
+// FIX: esc_html( $current_option )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php echo $current_option === $user_id ? 'selected' : '' ?>
```

### 🟢 XSS — `admin/class-list-table-archive.php:904` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-list-table-archive.php
+++ b/admin/class-list-table-archive.php
@@ -904 +904 @@
+// FIX: esc_html( $current_option )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php echo $current_option === '' ? 'selected' : '' ?>
```

### 🟢 XSS — `admin/class-list-table-archive.php:911` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-list-table-archive.php
+++ b/admin/class-list-table-archive.php
@@ -911 +911 @@
+// FIX: esc_html( $current_option )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php echo $current_option === $date ? 'selected' : '' ?>
```

### 🟢 XSS — `admin/class-list-table-archive.php:962` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-list-table-archive.php
+++ b/admin/class-list-table-archive.php
@@ -962 +962 @@
+// FIX: esc_html( $current_option )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php echo $current_option === '' ? 'selected' : '' ?>
```

### 🟢 XSS — `admin/class-list-table-archive.php:970` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-list-table-archive.php
+++ b/admin/class-list-table-archive.php
@@ -970 +970 @@
+// FIX: esc_html( $current_option )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php echo $current_option === $date ? 'selected' : '' ?>
```

### 🟢 XSS — `admin/class-list-table-archive.php:998` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-list-table-archive.php
+++ b/admin/class-list-table-archive.php
@@ -998 +998 @@
+// FIX: esc_html( $current_option )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php echo $current_option === '' ? 'selected' : '' ?>
```

### 🟢 XSS — `admin/class-list-table-archive.php:1004` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-list-table-archive.php
+++ b/admin/class-list-table-archive.php
@@ -1004 +1004 @@
+// FIX: esc_html( $current_option )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php echo $current_option === $user_id ? 'selected' : '' ?>
```

### 🟢 XSS — `admin/class-list-table-archive.php:1034` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-list-table-archive.php
+++ b/admin/class-list-table-archive.php
@@ -1034 +1034 @@
+// FIX: esc_html( $current_option )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php echo $current_option === '' ? 'selected' : '' ?>
```

### 🟢 XSS — `admin/class-list-table-archive.php:1040` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-list-table-archive.php
+++ b/admin/class-list-table-archive.php
@@ -1040 +1040 @@
+// FIX: esc_html( $current_option )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php echo $current_option === $user_id ? 'selected' : '' ?>
```

### 🟢 XSS — `admin/class-list-table_rvy.php:1494` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-list-table_rvy.php
+++ b/admin/class-list-table_rvy.php
@@ -1494 +1494 @@
+// FIX: esc_html( $current_option )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php echo $current_option === '' ? 'selected' : '' ?>
```

### 🟢 XSS — `admin/class-list-table_rvy.php:1500` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-list-table_rvy.php
+++ b/admin/class-list-table_rvy.php
@@ -1500 +1500 @@
+// FIX: esc_html( $current_option )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php echo $current_option === $user_id ? 'selected' : '' ?>
```

### 🟢 XSS — `admin/class-list-table_rvy.php:1529` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-list-table_rvy.php
+++ b/admin/class-list-table_rvy.php
@@ -1529 +1529 @@
+// FIX: esc_html( $current_option )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php echo $current_option === '' ? 'selected' : '' ?>
```

### 🟢 XSS — `admin/class-list-table_rvy.php:1536` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-list-table_rvy.php
+++ b/admin/class-list-table_rvy.php
@@ -1536 +1536 @@
+// FIX: esc_html( $current_option )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php echo $current_option === $date ? 'selected' : '' ?>
```

### 🟢 XSS — `admin/class-list-table_rvy.php:1565` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-list-table_rvy.php
+++ b/admin/class-list-table_rvy.php
@@ -1565 +1565 @@
+// FIX: esc_html( $current_option )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php echo $current_option === '' ? 'selected' : '' ?>
```

### 🟢 XSS — `admin/class-list-table_rvy.php:1571` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-list-table_rvy.php
+++ b/admin/class-list-table_rvy.php
@@ -1571 +1571 @@
+// FIX: esc_html( $current_option )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php echo $current_option === $post_id ? 'selected' : '' ?>
```

### 🟢 XSS — `admin/class-list-table_rvy.php:1600` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-list-table_rvy.php
+++ b/admin/class-list-table_rvy.php
@@ -1600 +1600 @@
+// FIX: esc_html( $current_option )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php echo $current_option === '' ? 'selected' : '' ?>
```

### 🟢 XSS — `admin/class-list-table_rvy.php:1606` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-list-table_rvy.php
+++ b/admin/class-list-table_rvy.php
@@ -1606 +1606 @@
+// FIX: esc_html( $current_option )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php echo $current_option === $user_id ? 'selected' : '' ?>
```

### 🟣 BROKEN_ACCESS_CONTROL — `revisionary_main.php:376` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rvy_dismiss_frontend_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax dismissFrontendNotice() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `rvy_init-functions.php:1315` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rvy_dismiss_msg`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax _revisionary_dashboard_dismiss_msg() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/class-list-table-archive.php:1250` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-list-table-archive.php
+++ b/admin/class-list-table-archive.php
@@ -1250 +1250 @@
+				// FIX: esc_html( $integer )   /* or esc_attr / wp_kses_post depending on context */
 				value="<?php if ($integer) echo (int) $_REQUEST[$field]; else echo esc_attr(sanitize_key( $_REQUEST[$field])); //phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

### ⚫ XSS — `admin/class-list-table_rvy.php:801` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-list-table_rvy.php
+++ b/admin/class-list-table_rvy.php
@@ -801 +801 @@
+				// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<a href='" . esc_url($url) . "'><span class='dashicons dashicons-cover-image' title='" . esc_attr__('View preview', 'revisionary') . "'></span></a>";
```

### ⚫ XSS — `admin/class-list-table_rvy.php:1796` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-list-table_rvy.php
+++ b/admin/class-list-table_rvy.php
@@ -1796 +1796 @@
+		// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<a href="' . esc_url($url) . '">';
```

### ⚫ XSS — `admin/options.php:1727` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/options.php
+++ b/admin/options.php
@@ -1727 +1727 @@
+			// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_url(wp_nonce_url(add_query_arg('rvy_flush_flags', 1, esc_url(esc_url_raw($_SERVER['REQUEST_URI']))), 'flush-flags') )?>"><?php esc_html_e('Regenerate "post has revision" flags', 'revisionary');?></a>
```

### ⚫ OPEN_REDIRECT — `admin/post-edit-block-ui_rvy.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/post-edit-block-ui_rvy.php
+++ b/admin/post-edit-block-ui_rvy.php
@@ -34 +34 @@
+                        // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
                         wp_redirect(esc_url_raw($_SERVER['REQUEST_URI']));
```

### ⚫ OPEN_REDIRECT — `admin/revision-action_rvy.php:1884` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/revision-action_rvy.php
+++ b/admin/revision-action_rvy.php
@@ -1884 +1884 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 			wp_redirect( esc_url(esc_url_raw($_SERVER['REQUEST_URI'])) );  // if one of the revised pages is being accessed now, redirect back so revision is published on first access
```

### ⚫ XSS — `admin/revision-queue_rvy.php:234` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/revision-queue_rvy.php
+++ b/admin/revision-queue_rvy.php
@@ -234 +234 @@
+// FIX: esc_html( $_REQUEST['post_status'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="post_status" class="post_status_page" value="<?php echo !empty($_REQUEST['post_status']) ? esc_attr(sanitize_key($_REQUEST['post_status'])) : 'all'; ?>" />
```

---

```
======================================
Round Summary

Target:          revisionary
Version:         3.9.0
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      22  FalsePositives(x-verified): 7
Root Cause:      <option <?php echo $current_option === '' ? 'selected' : '' ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
