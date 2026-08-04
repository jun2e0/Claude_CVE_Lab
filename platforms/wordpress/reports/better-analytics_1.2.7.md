# Vulnerability Scan Report — `better-analytics` v1.2.7

- Generated: 2026-08-04 06:44:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f05605b8197a0a7793ef395c8456ee3e65983ad0ac0d976a8d4508d882d233ce`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 18 |

## Findings (candidates / confirmed)

### 🟠 XSS — `library/DigitalPointBetterAnalytics/Base/Admin.php:302` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/library/DigitalPointBetterAnalytics/Base/Admin.php
+++ b/library/DigitalPointBetterAnalytics/Base/Admin.php
@@ -302 +302 @@
+				// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 				echo sprintf('%1$s %2$s', esc_html__('Invalid method:', 'better-analytics'), $method);
```

### 🟠 OPTIONS_WRITE — `library/DigitalPointBetterAnalytics/ControllerAdmin/Analytics.php:21` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/library/DigitalPointBetterAnalytics/ControllerAdmin/Analytics.php
+++ b/library/DigitalPointBetterAnalytics/ControllerAdmin/Analytics.php
@@ -21 +21 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('ba_dashboard_pick', array('dimension' => $_POST['dimension'], 'metric' => $_POST['metric'], 'days' => $_POST['days'], 'realtime' => $_POST['realtime']));
```

### 🟠 XSS — `library/DigitalPointBetterAnalytics/Widget/Stats.php:166` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches printf with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches printf

**Suggested fix (diff):**

```diff
--- a/library/DigitalPointBetterAnalytics/Widget/Stats.php
+++ b/library/DigitalPointBetterAnalytics/Widget/Stats.php
@@ -166 +166 @@
+			// FIX: esc_html( $instance['format'] )   /* or esc_attr / wp_kses_post depending on context */
 			printf($instance['format'], $metricTitle, number_format_i18n($stats));
```

### 🟡 XSS — `library/DigitalPointBetterAnalytics/Base/Admin.php:337` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/library/DigitalPointBetterAnalytics/Base/Admin.php
+++ b/library/DigitalPointBetterAnalytics/Base/Admin.php
@@ -337 +337 @@
+// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 echo sprintf('%1$s<br /><br /><b>%2$s</b>: %3$s', esc_html__('Invalid Google API Code:', 'better-analytics'), $response->error, $response->error_description);
```

### 🟡 XSS — `library/DigitalPointBetterAnalytics/Base/Admin.php:343` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/library/DigitalPointBetterAnalytics/Base/Admin.php
+++ b/library/DigitalPointBetterAnalytics/Base/Admin.php
@@ -343 +343 @@
+// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 echo sprintf('%1$s:<br /><br />%2$s', esc_html__('Unknown Google API Error:', 'better-analytics'), nl2br(var_export($response, true)));
```

### ⚪ XSS — `library/DigitalPointBetterAnalytics/ViewAdmin/reports/area_charts.php:86` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/library/DigitalPointBetterAnalytics/ViewAdmin/reports/area_charts.php
+++ b/library/DigitalPointBetterAnalytics/ViewAdmin/reports/area_charts.php
@@ -86 +86 @@
+		// FIX: esc_html( $_REQUEST['page_path'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input type="number" id="ba_minimum" name="minimum" value="' . (empty($_REQUEST['page_path']) ? 100 : 1) . '" min="0" step="100">
```

### 🔶 XSS — `library/DigitalPointBetterAnalytics/Base/Public.php:574` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ba_exp_live)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `library/DigitalPointBetterAnalytics/ViewAdmin/reports/area_charts.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library/DigitalPointBetterAnalytics/ViewAdmin/reports/area_charts.php
+++ b/library/DigitalPointBetterAnalytics/ViewAdmin/reports/area_charts.php
@@ -16 +16 @@
+	// FIX: esc_html( $_REQUEST['page_path'] )   /* or esc_attr / wp_kses_post depending on context */
 	<a class="nav-tab" href="<?php echo menu_page_url('better-analytics_heatmaps', false) . (!empty($_REQUEST['page_path']) ? '&page_path=' . urlencode($_REQUEST['page_path']) : ''); ?>"><?php esc_html_e( 'Weekly Heat Maps', 'better-analytics' ); ?></a>
```

### ⚫ XSS — `library/DigitalPointBetterAnalytics/ViewAdmin/reports/area_charts.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library/DigitalPointBetterAnalytics/ViewAdmin/reports/area_charts.php
+++ b/library/DigitalPointBetterAnalytics/ViewAdmin/reports/area_charts.php
@@ -17 +17 @@
+	// FIX: esc_html( $_REQUEST['page_path'] )   /* or esc_attr / wp_kses_post depending on context */
 	<a class="nav-tab nav-tab-active" href="<?php echo menu_page_url('better-analytics_areacharts', false) . (!empty($_REQUEST['page_path']) ? '&page_path=' . urlencode($_REQUEST['page_path']) : ''); ?>"><?php esc_html_e( 'Charts', 'better-analytics' ); ?></a>
```

### ⚫ XSS — `library/DigitalPointBetterAnalytics/ViewAdmin/reports/area_charts.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library/DigitalPointBetterAnalytics/ViewAdmin/reports/area_charts.php
+++ b/library/DigitalPointBetterAnalytics/ViewAdmin/reports/area_charts.php
@@ -18 +18 @@
+	// FIX: esc_html( $_REQUEST['page_path'] )   /* or esc_attr / wp_kses_post depending on context */
 	<a class="nav-tab" href="<?php echo menu_page_url('better-analytics_events', false) . (!empty($_REQUEST['page_path']) ? '&page_path=' . urlencode($_REQUEST['page_path']) : ''); ?>"><?php esc_html_e( 'Events', 'better-analytics' ); ?></a>
```

### ⚫ XSS — `library/DigitalPointBetterAnalytics/ViewAdmin/reports/area_charts.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library/DigitalPointBetterAnalytics/ViewAdmin/reports/area_charts.php
+++ b/library/DigitalPointBetterAnalytics/ViewAdmin/reports/area_charts.php
@@ -19 +19 @@
+	// FIX: esc_html( $_REQUEST['page_path'] )   /* or esc_attr / wp_kses_post depending on context */
 	<a class="nav-tab" href="<?php echo menu_page_url('better-analytics_monitor', false) . (!empty($_REQUEST['page_path']) ? '&page_path=' . urlencode($_REQUEST['page_path']) : ''); ?>"><?php esc_html_e( 'Issue Monitoring', 'better-analytics' ); ?></a>
```

### ⚫ XSS — `library/DigitalPointBetterAnalytics/ViewAdmin/reports/area_charts.php:108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library/DigitalPointBetterAnalytics/ViewAdmin/reports/area_charts.php
+++ b/library/DigitalPointBetterAnalytics/ViewAdmin/reports/area_charts.php
@@ -108 +108 @@
+			// FIX: esc_html( $_REQUEST['page_path'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" id="ba_page_path" value="' . htmlspecialchars($_REQUEST['page_path']) . '">';
```

### ⚫ XSS — `library/DigitalPointBetterAnalytics/ViewAdmin/reports/area_charts.php:111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library/DigitalPointBetterAnalytics/ViewAdmin/reports/area_charts.php
+++ b/library/DigitalPointBetterAnalytics/ViewAdmin/reports/area_charts.php
@@ -111 +111 @@
+			// FIX: esc_html( $_REQUEST['page_path'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo esc_html($_REQUEST['page_path']) . '
```

### ⚫ XSS — `library/DigitalPointBetterAnalytics/ViewAdmin/reports/events.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library/DigitalPointBetterAnalytics/ViewAdmin/reports/events.php
+++ b/library/DigitalPointBetterAnalytics/ViewAdmin/reports/events.php
@@ -13 +13 @@
+	// FIX: esc_html( $_REQUEST['page_path'] )   /* or esc_attr / wp_kses_post depending on context */
 	<a class="nav-tab" href="<?php echo menu_page_url('better-analytics_heatmaps', false) . (!empty($_REQUEST['page_path']) ? '&page_path=' . urlencode($_REQUEST['page_path']) : ''); ?>"><?php esc_html_e( 'Weekly Heat Maps', 'better-analytics' ); ?></a>
```

### ⚫ XSS — `library/DigitalPointBetterAnalytics/ViewAdmin/reports/events.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library/DigitalPointBetterAnalytics/ViewAdmin/reports/events.php
+++ b/library/DigitalPointBetterAnalytics/ViewAdmin/reports/events.php
@@ -14 +14 @@
+	// FIX: esc_html( $_REQUEST['page_path'] )   /* or esc_attr / wp_kses_post depending on context */
 	<a class="nav-tab" href="<?php echo menu_page_url('better-analytics_areacharts', false) . (!empty($_REQUEST['page_path']) ? '&page_path=' . urlencode($_REQUEST['page_path']) : ''); ?>"><?php esc_html_e( 'Charts', 'better-analytics' ); ?></a>
```

### ⚫ XSS — `library/DigitalPointBetterAnalytics/ViewAdmin/reports/events.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library/DigitalPointBetterAnalytics/ViewAdmin/reports/events.php
+++ b/library/DigitalPointBetterAnalytics/ViewAdmin/reports/events.php
@@ -15 +15 @@
+	// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 	<a class="nav-tab<?php echo ($type == 'events' ? ' nav-tab-active' : ''); ?>" href="<?php echo menu_page_url('better-analytics_events', false) . (!empty($_REQUEST['page_path']) ? '&page_path=' . urlencode($_REQUEST['page_path']) : ''); ?>"><?php esc_html_e( 'Events', 'better-analytics' ); ?></a>
```

### ⚫ XSS — `library/DigitalPointBetterAnalytics/ViewAdmin/reports/events.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library/DigitalPointBetterAnalytics/ViewAdmin/reports/events.php
+++ b/library/DigitalPointBetterAnalytics/ViewAdmin/reports/events.php
@@ -16 +16 @@
+	// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 	<a class="nav-tab<?php echo ($type == 'monitor' ? ' nav-tab-active' : ''); ?>" href="<?php echo menu_page_url('better-analytics_monitor', false) . (!empty($_REQUEST['page_path']) ? '&page_path=' . urlencode($_REQUEST['page_path']) : ''); ?>"><?php esc_html_e( 'Issue Monitoring', 'better-analytics' ); ?></a>
```

### ⚫ XSS — `library/DigitalPointBetterAnalytics/ViewAdmin/reports/events.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library/DigitalPointBetterAnalytics/ViewAdmin/reports/events.php
+++ b/library/DigitalPointBetterAnalytics/ViewAdmin/reports/events.php
@@ -39 +39 @@
+			// FIX: esc_html( $_REQUEST['page_path'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" id="ba_page_path" value="' . htmlspecialchars($_REQUEST['page_path']) . '">';
```

### ⚫ XSS — `library/DigitalPointBetterAnalytics/ViewAdmin/reports/events.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library/DigitalPointBetterAnalytics/ViewAdmin/reports/events.php
+++ b/library/DigitalPointBetterAnalytics/ViewAdmin/reports/events.php
@@ -41 +41 @@
+			// FIX: esc_html( $_REQUEST['page_path'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo esc_html($_REQUEST['page_path']) . '
```

### ⚫ XSS — `library/DigitalPointBetterAnalytics/ViewAdmin/reports/heatmaps.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library/DigitalPointBetterAnalytics/ViewAdmin/reports/heatmaps.php
+++ b/library/DigitalPointBetterAnalytics/ViewAdmin/reports/heatmaps.php
@@ -13 +13 @@
+	// FIX: esc_html( $_REQUEST['page_path'] )   /* or esc_attr / wp_kses_post depending on context */
 	<a class="nav-tab nav-tab-active" href="<?php echo menu_page_url('better-analytics_heatmaps', false) . (!empty($_REQUEST['page_path']) ? '&page_path=' . urlencode($_REQUEST['page_path']) : ''); ?>"><?php esc_html_e( 'Weekly Heat Maps', 'better-analytics' ); ?></a>
```

### ⚫ XSS — `library/DigitalPointBetterAnalytics/ViewAdmin/reports/heatmaps.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library/DigitalPointBetterAnalytics/ViewAdmin/reports/heatmaps.php
+++ b/library/DigitalPointBetterAnalytics/ViewAdmin/reports/heatmaps.php
@@ -14 +14 @@
+	// FIX: esc_html( $_REQUEST['page_path'] )   /* or esc_attr / wp_kses_post depending on context */
 	<a class="nav-tab" href="<?php echo menu_page_url('better-analytics_areacharts', false) . (!empty($_REQUEST['page_path']) ? '&page_path=' . urlencode($_REQUEST['page_path']) : ''); ?>"><?php esc_html_e( 'Charts', 'better-analytics' ); ?></a>
```

### ⚫ XSS — `library/DigitalPointBetterAnalytics/ViewAdmin/reports/heatmaps.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library/DigitalPointBetterAnalytics/ViewAdmin/reports/heatmaps.php
+++ b/library/DigitalPointBetterAnalytics/ViewAdmin/reports/heatmaps.php
@@ -15 +15 @@
+	// FIX: esc_html( $_REQUEST['page_path'] )   /* or esc_attr / wp_kses_post depending on context */
 	<a class="nav-tab" href="<?php echo menu_page_url('better-analytics_events', false) . (!empty($_REQUEST['page_path']) ? '&page_path=' . urlencode($_REQUEST['page_path']) : ''); ?>"><?php esc_html_e( 'Events', 'better-analytics' ); ?></a>
```

### ⚫ XSS — `library/DigitalPointBetterAnalytics/ViewAdmin/reports/heatmaps.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library/DigitalPointBetterAnalytics/ViewAdmin/reports/heatmaps.php
+++ b/library/DigitalPointBetterAnalytics/ViewAdmin/reports/heatmaps.php
@@ -16 +16 @@
+	// FIX: esc_html( $_REQUEST['page_path'] )   /* or esc_attr / wp_kses_post depending on context */
 	<a class="nav-tab" href="<?php echo menu_page_url('better-analytics_monitor', false) . (!empty($_REQUEST['page_path']) ? '&page_path=' . urlencode($_REQUEST['page_path']) : ''); ?>"><?php esc_html_e( 'Issue Monitoring', 'better-analytics' ); ?></a>
```

### ⚫ XSS — `library/DigitalPointBetterAnalytics/ViewAdmin/reports/heatmaps.php:135` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library/DigitalPointBetterAnalytics/ViewAdmin/reports/heatmaps.php
+++ b/library/DigitalPointBetterAnalytics/ViewAdmin/reports/heatmaps.php
@@ -135 +135 @@
+				// FIX: esc_html( $_REQUEST['page_path'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" id="ba_page_path" value="' . htmlspecialchars($_REQUEST['page_path']) . '">';
```

### ⚫ XSS — `library/DigitalPointBetterAnalytics/ViewAdmin/reports/heatmaps.php:137` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library/DigitalPointBetterAnalytics/ViewAdmin/reports/heatmaps.php
+++ b/library/DigitalPointBetterAnalytics/ViewAdmin/reports/heatmaps.php
@@ -137 +137 @@
+				// FIX: esc_html( $_REQUEST['page_path'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo esc_html($_REQUEST['page_path']) . '
```

---

```
======================================
Round Summary

Target:          better-analytics
Version:         1.2.7
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 18
Root Cause:      echo sprintf('%1$s %2$s', esc_html__('Invalid method:', 'better-analytics'), $me
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
