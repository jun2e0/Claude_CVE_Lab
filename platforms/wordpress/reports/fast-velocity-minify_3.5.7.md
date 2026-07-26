# Vulnerability Scan Report — `fast-velocity-minify` v3.5.7

- Generated: 2026-07-26 10:07:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2700d294565c9fb74a37121bfd6a379f12a513314a71115951e758b74411ff44`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `inc/serverinfo.php:17` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/serverinfo.php
+++ b/inc/serverinfo.php
@@ -17 +17 @@
+// FIX: esc_html( $_SERVER["SERVER_SOFTWARE"] )   /* or esc_attr / wp_kses_post depending on context */
 echo'Server:       '. $_SERVER["SERVER_SOFTWARE"] . PHP_EOL;
```

### 🟡 XSS — `inc/serverinfo.php:26` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/serverinfo.php
+++ b/inc/serverinfo.php
@@ -26 +26 @@
+// FIX: esc_html( $_SERVER['SERVER_NAME'] )   /* or esc_attr / wp_kses_post depending on context */
 echo'Hostname:     '. $_SERVER['SERVER_NAME'] . PHP_EOL;
```

### 🟡 XSS — `libs/matthiasmullie/minify/bin/minifycss:41` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/matthiasmullie/minify/bin/minifycss
+++ b/libs/matthiasmullie/minify/bin/minifycss
@@ -41 +41 @@
+// FIX: esc_html( $minifier )   /* or esc_attr / wp_kses_post depending on context */
 echo $minifier->minify();
```

### 🟡 XSS — `libs/matthiasmullie/minify/bin/minifyjs:41` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/matthiasmullie/minify/bin/minifyjs
+++ b/libs/matthiasmullie/minify/bin/minifyjs
@@ -41 +41 @@
+// FIX: esc_html( $minifier )   /* or esc_attr / wp_kses_post depending on context */
 echo $minifier->minify();
```

### ⚪ XSS — `layout/admin-layout.php:11` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/layout/admin-layout.php
+++ b/layout/admin-layout.php
@@ -11 +11 @@
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	<a href="?page=fvm" class="nav-tab  <?php echo $active_tab == 'settings' ? 'nav-tab-active' : ''; ?>"><?php _e( 'Settings', 'fast-velocity-minify' ); ?></a>
```

### ⚪ XSS — `layout/admin-layout.php:12` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/layout/admin-layout.php
+++ b/layout/admin-layout.php
@@ -12 +12 @@
-	<a href="?page=fvm&tab=status" class="nav-tab <?php echo $active_tab == 'status' ? 'nav-tab-active' : ''; ?>"><?php _e( 'Status', 'fast-velocity-minify' ); ?></a> 
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
+	<a href="?page=fvm&tab=status" class="nav-tab <?php echo $active_tab == 'status' ? 'nav-tab-active' : ''; ?>"><?php _e( 'Status', 'fast-velocity-minify' ); ?></a>
```

### ⚪ XSS — `layout/admin-layout.php:14` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/layout/admin-layout.php
+++ b/layout/admin-layout.php
@@ -14 +14 @@
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	<a href="?page=fvm&tab=help" class="nav-tab <?php echo $active_tab == 'help' ? 'nav-tab-active' : ''; ?>"><?php _e( 'Help', 'fast-velocity-minify' ); ?></a>
```

## Cross-verified false positives

### ⚫ XSS — `layout/admin-layout.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/layout/admin-layout.php
+++ b/layout/admin-layout.php
@@ -13 +13 @@
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	<?php /*<a href="?page=fvm&tab=upgrade" class="nav-tab <?php echo $active_tab == 'upgrade' ? 'nav-tab-active' : ''; ?>"><?php _e( 'Upgrade', 'fast-velocity-minify' ); ?></a>*/ ?>
```

---

```
======================================
Round Summary

Target:          fast-velocity-minify
Version:         3.5.7
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 1
Root Cause:      echo'Server:       '. $_SERVER["SERVER_SOFTWARE"] . PHP_EOL;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
