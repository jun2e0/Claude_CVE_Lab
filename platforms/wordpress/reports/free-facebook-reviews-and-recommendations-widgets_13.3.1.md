# Vulnerability Scan Report — `free-facebook-reviews-and-recommendations-widgets` v13.3.1

- Generated: 2026-07-27 04:48:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6e4dc53e2fb2f2891928f568d1f829a1a2bb34f686b6b37beddbcdf4b240fe5c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🟡 LFI — `include/admin.php:240` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/admin.php
+++ b/include/admin.php
@@ -240 +240 @@
+// FIX: use an allowlist; validate_file($selectedTab) and restrict to a known base dir
 <?php include(plugin_dir_path(__FILE__) . '../tabs' . DIRECTORY_SEPARATOR . $selectedTab . '.php'); ?>
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `include/admin.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/include/admin.php
+++ b/include/admin.php
@@ -46 +46 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $_GET['page'], home_url() ) )
 header('Location: admin.php?page=' . sanitize_text_field(wp_unslash($_GET['page'])) .'&tab=advanced');
```

### ⚫ OPEN_REDIRECT — `include/admin.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/include/admin.php
+++ b/include/admin.php
@@ -50 +50 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $_GET['page'], home_url() ) )
 header('Location: admin.php?page=' . sanitize_text_field(wp_unslash($_GET['page'])) .'&tab=advanced');
```

### ⚫ HEADER_INJECTION — `include/admin.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/admin.php
+++ b/include/admin.php
@@ -46 +46 @@
+// FIX: strip CR/LF and sanitize before header( $_GET['page'] )
 header('Location: admin.php?page=' . sanitize_text_field(wp_unslash($_GET['page'])) .'&tab=advanced');
```

### ⚫ HEADER_INJECTION — `include/admin.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/admin.php
+++ b/include/admin.php
@@ -50 +50 @@
+// FIX: strip CR/LF and sanitize before header( $_GET['page'] )
 header('Location: admin.php?page=' . sanitize_text_field(wp_unslash($_GET['page'])) .'&tab=advanced');
```

### ⚫ XSS — `include/admin.php:206` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/admin.php
+++ b/include/admin.php
@@ -206 +206 @@
+// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 href="<?php echo esc_url(admin_url('admin.php?page='. esc_attr(sanitize_text_field(wp_unslash($_GET['page']))) .'&tab='. esc_attr($tab['slug']))); ?>"
```

### ⚫ XSS — `include/admin.php:235` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/admin.php
+++ b/include/admin.php
@@ -235 +235 @@
+// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo esc_url(wp_nonce_url('?page='. esc_attr(sanitize_text_field(wp_unslash($_GET['page']))) .'&tab='. esc_attr(sanitize_text_field(wp_unslash($_GET['tab']))) .'&test_proxy', 'ti-test-proxy')); ?>" class="ti-btn ti-btn-loading-on-click"><?php echo esc_html(__('Test again', 'free-facebook-reviews-and-recommendations-widgets')); ?></a>
```

### ⚫ XSS — `tabs/free-widget-configurator.php:549` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/tabs/free-widget-configurator.php
+++ b/tabs/free-widget-configurator.php
@@ -549 +549 @@
+// FIX: esc_html( $pageDetails['avatar_url'] )   /* or esc_attr / wp_kses_post depending on context */
 <img src="<?php echo esc_url($pageDetails['avatar_url']); ?>" />
```

### ⚫ XSS — `tabs/free-widget-configurator.php:553` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/tabs/free-widget-configurator.php
+++ b/tabs/free-widget-configurator.php
@@ -553 +553 @@
+// FIX: esc_html( $pageDetails['name'] )   /* or esc_attr / wp_kses_post depending on context */
 <strong><?php echo esc_html($pageDetails['name']); ?></strong><br />
```

### ⚫ XSS — `tabs/free-widget-configurator.php:556` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/tabs/free-widget-configurator.php
+++ b/tabs/free-widget-configurator.php
@@ -556 +556 @@
+// FIX: esc_html( $pageDetails['address'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo esc_html($pageDetails['address']); ?><br />
```

---

```
======================================
Round Summary

Target:          free-facebook-reviews-and-recommendations-widgets
Version:         13.3.1
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 9
Root Cause:      <?php include(plugin_dir_path(__FILE__) . '../tabs' . DIRECTORY_SEPARATOR . $sel
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
