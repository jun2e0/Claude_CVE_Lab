# Vulnerability Scan Report — `searchpro` v4.1.10

- Generated: 2026-07-26 11:52:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `953310e8467bf3a3e9adf4288ecd0bf995f3fc8b86047ccd2dcbc012eb337785`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `admin/save-settings.php:22` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/save-settings.php
+++ b/admin/save-settings.php
@@ -22 +22 @@
+// FIX: wp_http_validate_url( $endpoint ) + host allowlist before the request
 wp_remote_post(BerqWP::$endpoint."free-user", [
```

### ⚪ PATH_TRAVERSAL — `api/store_cache.php:31` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/api/store_cache.php
+++ b/api/store_cache.php
@@ -31 +31 @@
+    // FIX: sanitize_file_name( basename( $cache_file ) ) + base-dir containment check
     file_put_contents($cache_file, $html);
```

### ⚪ PATH_TRAVERSAL — `api/store_cache.php:36` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/api/store_cache.php
+++ b/api/store_cache.php
@@ -36 +36 @@
+        // FIX: sanitize_file_name( basename( $cache_file ) ) + base-dir containment check
         file_put_contents($cache_file, $html);
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-berqwp.php:114` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:berqwp_enable_page_compression`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax enable_page_compression() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `api/store_javascript_cache.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/api/store_javascript_cache.php
+++ b/api/store_javascript_cache.php
@@ -37 +37 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(
```

### ⚫ LFI — `api/check_status.php:6` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/api/check_status.php
+++ b/api/check_status.php
@@ -6 +6 @@
+    // FIX: use an allowlist; validate_file($jsonData) and restrict to a known base dir
     $jsonData = file_get_contents('php://input');
```

### ⚫ LFI — `api/store_cache_webhook.php:28` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/api/store_cache_webhook.php
+++ b/api/store_cache_webhook.php
@@ -28 +28 @@
+    // FIX: use an allowlist; validate_file($jsonData) and restrict to a known base dir
     $jsonData = file_get_contents('php://input');
```

### ⚫ LFI — `api/update_configs.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/api/update_configs.php
+++ b/api/update_configs.php
@@ -19 +19 @@
+    // FIX: use an allowlist; validate_file($jsonData) and restrict to a known base dir
     $jsonData = file_get_contents('php://input');
```

### ⚫ LFI — `api/webhook.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/api/webhook.php
+++ b/api/webhook.php
@@ -21 +21 @@
+    // FIX: use an allowlist; validate_file($jsonData) and restrict to a known base dir
     $jsonData = file_get_contents('php://input');
```

### ⚫ XSS — `admin/admin-page.php:162` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin-page.php
+++ b/admin/admin-page.php
@@ -162 +162 @@
+                    // FIX: esc_html( $_GET['tab_id'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="bwp_current_tab_id" value="<?php echo !empty($_GET['tab_id']) ? esc_attr(sanitize_text_field(wp_unslash($_GET['tab_id']))) : 'dashboard'; ?>">
```

### ⚫ HEADER_INJECTION — `inc/class-berqwp.php:959` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-berqwp.php
+++ b/inc/class-berqwp.php
@@ -959 +959 @@
+				// FIX: strip CR/LF and sanitize before header( $_GET['tab_id'] )
 				header('location: ' . esc_url(admin_url('admin.php') . add_query_arg(['page' => 'berqwp', 'tab_id' => sanitize_text_field(wp_unslash($_GET['tab_id'] ?? ''))])));
```

### ⚫ XSS — `inc/class-berqwp.php:1161` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-berqwp.php
+++ b/inc/class-berqwp.php
@@ -1161 +1161 @@
+				// FIX: esc_html( $_GET['tab_id'] )   /* or esc_attr / wp_kses_post depending on context */
 				<form action="<?php echo esc_url(admin_url('admin.php') . add_query_arg(['page' => 'berqwp', 'tab_id' => sanitize_text_field(wp_unslash($_GET['tab_id'] ?? ''))])); ?>" method="post">
```

---

```
======================================
Round Summary

Target:          searchpro
Version:         4.1.10
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 8
Root Cause:      wp_remote_post(BerqWP::$endpoint."free-user", [
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
