# Vulnerability Scan Report — `true-lazy-analytics` v2.5.0

- Generated: 2026-08-10 10:42:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9be305e47f4d85ce492cc411e2e2b00b5ce5ea7188a36e76d5b6c5b143a588d6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 4 |

## Cross-verified false positives

### ⚫ XSS — `setting-page.php:126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/setting-page.php
+++ b/setting-page.php
@@ -126 +126 @@
+			// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_url(admin_url( 'admin.php?page='. TLAP_SLUG ) ); ?>" class="nav-tab<?php if ( !isset( $_GET['action'] ) || isset( $_GET['action'] ) && 'second-tab' != $_GET['action']  && 'third-tab' != $_GET['action'] && 'fourth-tab' != $_GET['action']) echo ' nav-tab-active'; ?>"><span class="dashicons dashicons-admin-generic"></span><?php esc_html_e('Main Settings', 'true-lazy-analytics'); ?></a>
```

### ⚫ XSS — `setting-page.php:127` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/setting-page.php
+++ b/setting-page.php
@@ -127 +127 @@
-			<a href="<?php echo esc_url( add_query_arg( array( 'action' => 'second-tab' ), admin_url( 'admin.php?page='.TLAP_SLUG ) ) ); ?>" class="nav-tab<?php if ( $second_tab ) echo ' nav-tab-active'; ?>"><span class="dashicons dashicons-chart-pie"></span><?php esc_html_e('Counters', 'true-lazy-analytics'); ?></a> 
+			// FIX: esc_html( $second_tab )   /* or esc_attr / wp_kses_post depending on context */
+			<a href="<?php echo esc_url( add_query_arg( array( 'action' => 'second-tab' ), admin_url( 'admin.php?page='.TLAP_SLUG ) ) ); ?>" class="nav-tab<?php if ( $second_tab ) echo ' nav-tab-active'; ?>"><span class="dashicons dashicons-chart-pie"></span><?php esc_html_e('Counters', 'true-lazy-analytics'); ?></a>
```

### ⚫ XSS — `setting-page.php:128` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/setting-page.php
+++ b/setting-page.php
@@ -128 +128 @@
+			// FIX: esc_html( $third_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_url( add_query_arg( array( 'action' => 'third-tab' ), admin_url( 'admin.php?page='.TLAP_SLUG ) ) ); ?>" class="nav-tab<?php if ( $third_tab ) echo ' nav-tab-active'; ?>"><span class="dashicons dashicons-chart-bar"></span><?php esc_html_e('Yandex Metrica', 'true-lazy-analytics'); ?></a>
```

### ⚫ XSS — `setting-page.php:129` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/setting-page.php
+++ b/setting-page.php
@@ -129 +129 @@
+			// FIX: esc_html( $fourth_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_url( add_query_arg( array( 'action' => 'fourth-tab' ), admin_url( 'admin.php?page='.TLAP_SLUG ) ) ); ?>" class="nav-tab<?php if ( $fourth_tab ) echo ' nav-tab-active'; ?>"><span class="dashicons dashicons-performance"></span><?php esc_html_e('Speed Up Your Website', 'true-lazy-analytics'); ?></a>
```

---

```
======================================
Round Summary

Target:          true-lazy-analytics
Version:         2.5.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 4
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
