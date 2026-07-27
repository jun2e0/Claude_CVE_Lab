# Vulnerability Scan Report — `star-addons-for-elementor` v1.2

- Generated: 2026-07-27 09:39:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fdde89bca8703263b5a9ae1a2ddfaf233bbff441f3652dbc566d97ad95bf3d41`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 5 |

## Cross-verified false positives

### ⚫ XSS — `includes/class-star-addons-options.php:67` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-star-addons-options.php
+++ b/includes/class-star-addons-options.php
@@ -67 +67 @@
-                    <li><a href="?page=star-addons-plugin-options&tab=tab_general" class="starad-nav-tab <?php echo $active_tab == 'tab_general' ? 'starad-nav-tab-active' : ''; ?>"><?php echo esc_html__('General', 'star-addons-for-elementor'); ?></a></li>  
+                    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
+                    <li><a href="?page=star-addons-plugin-options&tab=tab_general" class="starad-nav-tab <?php echo $active_tab == 'tab_general' ? 'starad-nav-tab-active' : ''; ?>"><?php echo esc_html__('General', 'star-addons-for-elementor'); ?></a></li>
```

### ⚫ XSS — `includes/class-star-addons-options.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-star-addons-options.php
+++ b/includes/class-star-addons-options.php
@@ -69 +69 @@
-                    <li><a href="?page=star-addons-plugin-options&tab=tab_widgets" class="starad-nav-tab <?php echo $active_tab == 'tab_widgets' ? 'starad-nav-tab-active' : ''; ?>"><?php echo esc_html__('Widgets', 'star-addons-for-elementor'); ?></a></li> 
+                    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
+                    <li><a href="?page=star-addons-plugin-options&tab=tab_widgets" class="starad-nav-tab <?php echo $active_tab == 'tab_widgets' ? 'starad-nav-tab-active' : ''; ?>"><?php echo esc_html__('Widgets', 'star-addons-for-elementor'); ?></a></li>
```

### ⚫ XSS — `includes/class-star-addons-options.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-star-addons-options.php
+++ b/includes/class-star-addons-options.php
@@ -71 +71 @@
+                    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                     <li><a href="?page=star-addons-plugin-options&tab=tab_features" class="starad-nav-tab <?php echo $active_tab == 'tab_features' ? 'starad-nav-tab-active' : ''; ?>"><?php echo esc_html__('Features', 'star-addons-for-elementor'); ?></a></li>
```

### ⚫ XSS — `includes/class-star-addons-options.php:73` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-star-addons-options.php
+++ b/includes/class-star-addons-options.php
@@ -73 +73 @@
-                    <li><a href="?page=star-addons-plugin-options&tab=tab_settings" class="starad-nav-tab <?php echo $active_tab == 'tab_settings' ? 'starad-nav-tab-active' : ''; ?>"><?php echo esc_html__('Settings', 'star-addons-for-elementor'); ?></a></li>  
+                    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
+                    <li><a href="?page=star-addons-plugin-options&tab=tab_settings" class="starad-nav-tab <?php echo $active_tab == 'tab_settings' ? 'starad-nav-tab-active' : ''; ?>"><?php echo esc_html__('Settings', 'star-addons-for-elementor'); ?></a></li>
```

### ⚫ XSS — `includes/class-star-addons-options.php:75` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-star-addons-options.php
+++ b/includes/class-star-addons-options.php
@@ -75 +75 @@
-                    <li><a href="?page=star-addons-plugin-options&tab=tab_premium" class="starad-nav-tab <?php echo $active_tab == 'tab_premium' ? 'starad-nav-tab-active' : ''; ?>"><?php echo esc_html__('Premium', 'star-addons-for-elementor'); ?></a></li> 
+                    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
+                    <li><a href="?page=star-addons-plugin-options&tab=tab_premium" class="starad-nav-tab <?php echo $active_tab == 'tab_premium' ? 'starad-nav-tab-active' : ''; ?>"><?php echo esc_html__('Premium', 'star-addons-for-elementor'); ?></a></li>
```

---

```
======================================
Round Summary

Target:          star-addons-for-elementor
Version:         1.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 5
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
