# Vulnerability Scan Report — `easy-swipebox` v1.1.2

- Generated: 2026-09-30 10:40:56Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0b008f2d69b4c1f48f6da5bc663ad71b0d5fac071b14b14ecffc02fa13bfdd88`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/class-easy-swipebox-admin.php:539` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-easy-swipebox-admin.php
+++ b/admin/class-easy-swipebox-admin.php
@@ -539 +539 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo admin_url('options-general.php?page=easy-swipebox-settings&tab=lightbox_options');?>" class="nav-tab <?php echo $active_tab == 'lightbox_options' ? 'nav-tab-active' : ''; ?>"><?php _e('Lightbox', $this->plugin_name); ?></a>
```

### 🟠 XSS — `admin/class-easy-swipebox-admin.php:540` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-easy-swipebox-admin.php
+++ b/admin/class-easy-swipebox-admin.php
@@ -540 +540 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo admin_url('options-general.php?page=easy-swipebox-settings&tab=autodetect_options');?>" class="nav-tab <?php echo $active_tab == 'autodetect_options' ? 'nav-tab-active' : ''; ?>"><?php _e('Autodetect', $this->plugin_name); ?></a>
```

### 🟠 XSS — `admin/class-easy-swipebox-admin.php:541` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-easy-swipebox-admin.php
+++ b/admin/class-easy-swipebox-admin.php
@@ -541 +541 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo admin_url('options-general.php?page=easy-swipebox-settings&tab=advanced_options');?>" class="nav-tab <?php echo $active_tab == 'advanced_options' ? 'nav-tab-active' : ''; ?>"><?php _e('Advanced', $this->plugin_name); ?></a>
```

### 🟠 XSS — `admin/class-easy-swipebox-admin.php:542` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-easy-swipebox-admin.php
+++ b/admin/class-easy-swipebox-admin.php
@@ -542 +542 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo admin_url('options-general.php?page=easy-swipebox-settings&tab=overview');?>" class="nav-tab <?php echo $active_tab == 'overview' ? 'nav-tab-active' : ''; ?>"><?php _e('Overview', $this->plugin_name); ?></a>
```

---

```
======================================
Round Summary

Target:          easy-swipebox
Version:         1.1.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      <a href="<?php echo admin_url('options-general.php?page=easy-swipebox-settings&t
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
