# Vulnerability Scan Report — `powered-cache` v3.7.3

- Generated: 2026-08-10 03:58:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7f42bb6cc81f5be231724ed751a627071c6bca5529dd570f917952fe45265440`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 2 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/admin/dashboard.php:574` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches printf with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches printf

**Suggested fix (diff):**

```diff
--- a/includes/admin/dashboard.php
+++ b/includes/admin/dashboard.php
@@ -574 +574 @@
+		// FIX: esc_html( $success_messages[ $_GET['pc_action'] )   /* or esc_attr / wp_kses_post depending on context */
 		printf( '<div class="notice notice-success is-dismissible"><p>%s</p></div>', $success_messages[ $_GET['pc_action'] ] ); // phpcs:ignore
```

### 🟠 XSS — `includes/admin/dashboard.php:584` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches printf with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches printf

**Suggested fix (diff):**

```diff
--- a/includes/admin/dashboard.php
+++ b/includes/admin/dashboard.php
@@ -584 +584 @@
+		// FIX: esc_html( $err_messages[ $_GET['pc_action'] )   /* or esc_attr / wp_kses_post depending on context */
 		printf( '<div class="notice notice-error is-dismissible"><p>%s</p></div>', $err_messages[ $_GET['pc_action'] ] ); // phpcs:ignore
```

### 🟠 LFI — `includes/classes/Config.php:227` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/classes/Config.php
+++ b/includes/classes/Config.php
@@ -227 +227 @@
+		// FIX: use an allowlist; validate_file($string) and restrict to a known base dir
 		$string .= "\t" . "\t" . 'include( $config_file );' . PHP_EOL;
```

### 🟠 LFI — `includes/classes/Config.php:237` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/classes/Config.php
+++ b/includes/classes/Config.php
@@ -237 +237 @@
+		// FIX: use an allowlist; validate_file($string) and restrict to a known base dir
 		$string .= "\t" . 'include( POWERED_CACHE_ADVANCED_CACHE_DROPIN );' . PHP_EOL;
```

### 🟠 LFI — `includes/classes/Config.php:239` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/classes/Config.php
+++ b/includes/classes/Config.php
@@ -239 +239 @@
+		// FIX: use an allowlist; validate_file($string) and restrict to a known base dir
 		$string .= "\t" . 'include( \'' . POWERED_CACHE_DROPIN_DIR . 'page-cache.php' . '\' );' . PHP_EOL;
```

### 🟡 XSS — `includes/file-optimizer.php:249` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/file-optimizer.php
+++ b/includes/file-optimizer.php
@@ -249 +249 @@
+// FIX: esc_html( $pre_output )   /* or esc_attr / wp_kses_post depending on context */
 echo $pre_output . $buf;
```

### 🟡 XSS — `includes/file-optimizer.php:372` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/file-optimizer.php
+++ b/includes/file-optimizer.php
@@ -372 +372 @@
+// FIX: esc_html( $pre_output )   /* or esc_attr / wp_kses_post depending on context */
 echo $pre_output . $output;
```

### 🔵 LFI — `includes/admin/dashboard.php:198` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/dashboard.php
+++ b/includes/admin/dashboard.php
@@ -198 +198 @@
+					// FIX: use an allowlist; validate_file($import_data) and restrict to a known base dir
 					$import_data     = file_get_contents( $_FILES['import_file']['tmp_name'] ); // phpcs:ignore
```

### ⚪ LFI — `includes/classes/Config.php:123` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/classes/Config.php
+++ b/includes/classes/Config.php
@@ -123 +123 @@
+		// FIX: use an allowlist; validate_file($string) and restrict to a known base dir
 		$string .= "\t" . 'include( POWERED_CACHE_OBJECT_CACHE_DROPIN );' . PHP_EOL;
```

### ⚪ LFI — `includes/classes/Config.php:125` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/classes/Config.php
+++ b/includes/classes/Config.php
@@ -125 +125 @@
+		// FIX: use an allowlist; validate_file($string) and restrict to a known base dir
 		$string .= "\t" . 'include( \'' . $object_caches[ $backend ] . '\' );' . PHP_EOL;
```

### 🔶 FILE_UPLOAD — `includes/file-optimizer.php:1` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `BLACKLIST-UPLOAD`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: BLACKLIST-UPLOAD in @file:includes\file-optimizer.php (reach=?) - denies ? | misses: phar,phtml,pht,phtm,htaccess,user.ini,shtml,inc,php,php5

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/dropins/page-cache.php:217` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in powered_cache_page_buffer (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          powered-cache
Version:         3.7.3
Finding:         xss via printf
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 0
Root Cause:      printf( '<div class="notice notice-success is-dismissible"><p>%s</p></div>', $su
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
