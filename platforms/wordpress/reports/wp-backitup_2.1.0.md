# Vulnerability Scan Report — `wp-backitup` v2.1.0

- Generated: 2026-08-03 10:13:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cea4374f94f63df4f1d2a34138dfaa9d3f99cc8f64b0cd4ac65b3f94a4a06426`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟡 likely_true_positive_semgrep | 3 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟠 LFI — `lib/includes/class-wpbackitup-admin.php:1110` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches readfile with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/lib/includes/class-wpbackitup-admin.php
+++ b/lib/includes/class-wpbackitup-admin.php
@@ -1110 +1110 @@
+// FIX: use an allowlist; validate_file($log) and restrict to a known base dir
 readfile($log);
```

### 🟠 LFI — `lib/includes/class-wpbackitup-admin.php:1144` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches readfile with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/lib/includes/class-wpbackitup-admin.php
+++ b/lib/includes/class-wpbackitup-admin.php
@@ -1144 +1144 @@
+// FIX: use an allowlist; validate_file($log) and restrict to a known base dir
 readfile( $log );
```

### 🟠 LFI — `lib/includes/class-wpbackitup-admin.php:1298` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches readfile with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/lib/includes/class-wpbackitup-admin.php
+++ b/lib/includes/class-wpbackitup-admin.php
@@ -1298 +1298 @@
+// FIX: use an allowlist; validate_file($log) and restrict to a known base dir
 readfile($log);
```

### 🟡 LFI — `lib/includes/handler_download.php:103` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/includes/handler_download.php
+++ b/lib/includes/handler_download.php
@@ -103 +103 @@
+// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 $handle = fopen($backup_path, 'rb');
```

### 🟡 XSS — `lib/includes/handler_download.php:125` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/includes/handler_download.php
+++ b/lib/includes/handler_download.php
@@ -125 +125 @@
+// FIX: esc_html( $buffer )   /* or esc_attr / wp_kses_post depending on context */
 echo $buffer;
```

### 🟡 LFI — `lib/includes/handler_viewlog.php:39` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/includes/handler_viewlog.php
+++ b/lib/includes/handler_viewlog.php
@@ -39 +39 @@
+// FIX: use an allowlist; validate_file($log_path) and restrict to a known base dir
 readfile($log_path);
```

## Cross-verified false positives

### ⚫ XSS — `lib/includes/class-admin-notice.php:504` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/includes/class-admin-notice.php
+++ b/lib/includes/class-admin-notice.php
@@ -504 +504 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			echo esc_html( $this->dismiss_notice( $id , $temp_dismiss , $updated_at ) );
```

### ⚫ XSS — `views/about.php:58` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/about.php
+++ b/views/about.php
@@ -58 +58 @@
+			// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab <?php echo $selected == 'getting-started' ? 'nav-tab-active' : ''; ?>" href="<?php echo esc_url( network_admin_url( add_query_arg( array( 'page' => 'wp-backitup-about' ), 'admin.php' ) ) ); ?>">
```

### ⚫ XSS — `views/about.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/about.php
+++ b/views/about.php
@@ -61 +61 @@
+// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 <!--			<a class="nav-tab --><?php //echo $selected == 'whats-new' ? 'nav-tab-active' : ''; ?><!--" href="--><?php //echo esc_url( network_admin_url( add_query_arg( array( 'page' => 'wp-backitup-about','tab'=>'whats-new'  ), 'admin.php' ) ) ); ?><!--">-->
```

### ⚫ XSS — `views/about.php:64` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/about.php
+++ b/views/about.php
@@ -64 +64 @@
+			// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab <?php echo $selected == 'premium' ? 'nav-tab-active' : ''; ?>" href="<?php echo esc_url( network_admin_url( add_query_arg( array( 'page' => 'wp-backitup-about','tab'=>'premium' ), 'admin.php' ) ) ); ?>">
```

### ⚫ XSS — `views/support.php:68` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/support.php
+++ b/views/support.php
@@ -68 +68 @@
+			// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab <?php echo $selected == 'support' ? 'nav-tab-active' : ''; ?>" href="<?php echo esc_url( network_admin_url( add_query_arg( array( 'page' => 'wp-backitup-support' ), 'admin.php' ) ) ); ?>">
```

### ⚫ XSS — `views/support.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/support.php
+++ b/views/support.php
@@ -71 +71 @@
+			// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab <?php echo $selected == 'send-logs' ? 'nav-tab-active' : ''; ?>" href="<?php echo esc_url( network_admin_url( add_query_arg( array('page' => 'wp-backitup-support','tab'  => 'send-logs'), 'admin.php' ) ) ); ?>">
```

### ⚫ XSS — `views/support.php:75` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/support.php
+++ b/views/support.php
@@ -75 +75 @@
+			// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab <?php echo $selected == 'download-logs' ? 'nav-tab-active' : ''; ?>" href="<?php echo esc_url( network_admin_url( add_query_arg( array('page' => 'wp-backitup-support','tab'  => 'download-logs'), 'admin.php' ) ) ); ?>">
```

### ⚫ XSS — `views/support.php:81` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/support.php
+++ b/views/support.php
@@ -81 +81 @@
+				// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php echo $selected == 'advanced' ? 'nav-tab-active' : ''; ?>" href="<?php echo esc_url( network_admin_url( add_query_arg( array('page' => 'wp-backitup-support','tab'  => 'advanced'), 'admin.php' ) ) ); ?>">
```

---

```
======================================
Round Summary

Target:          wp-backitup
Version:         2.1.0
Finding:         lfi via readfile
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 8
Root Cause:      readfile($log);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
