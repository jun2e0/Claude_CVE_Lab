# Vulnerability Scan Report — `another-wordpress-classifieds-plugin` v4.4.8

- Generated: 2026-07-25 06:31:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cf3f2e92ea7251d61f0e785e5dd1e67aa0bb20f7930dd271c5d9ffbfe01803fe`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 RCE — `functions.php:1314` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [interprocedural (param $value)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -1314 +1314 @@
+        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
         $value = call_user_func( $sanitize, $value );
```

### 🟡 DESERIALIZE — `includes/class-cookie-manager.php:35` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-cookie-manager.php
+++ b/includes/class-cookie-manager.php
@@ -35 +35 @@
+// FIX: json_decode($serialized_value) OR unserialize($serialized_value, ['allowed_classes' => false])
 return maybe_unserialize( $serialized_value );
```

### ⚪ RCE — `functions.php:233` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -233 +233 @@
+        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
         $value = call_user_func( $function, $value );
```

### ⚪ XSS — `functions.php:2166` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -2166 +2166 @@
+    // FIX: esc_html( $params['echo'] )   /* or esc_attr / wp_kses_post depending on context */
     if ( $params['echo'] ) {
```

### ⚪ XSS — `functions.php:2261` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -2261 +2261 @@
+    // FIX: esc_html( $params['echo'] )   /* or esc_attr / wp_kses_post depending on context */
     if ( $params['echo'] ) {
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/admin-panel.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:disable-quick-start-guide-notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax disable_quick_start_guide_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/admin-panel.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:disable-widget-modification-notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax disable_widget_modification_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/functions/payments.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/functions/payments.php
+++ b/includes/functions/payments.php
@@ -26 +26 @@
+    // FIX: use an allowlist; validate_file($raw_post_body) and restrict to a known base dir
     $raw_post_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/media/class-file-uploader.php:154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/media/class-file-uploader.php
+++ b/includes/media/class-file-uploader.php
@@ -154 +154 @@
+            // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
             $content = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          another-wordpress-classifieds-plugin
Version:         4.4.8
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 2
Root Cause:      $value = call_user_func( $sanitize, $value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
