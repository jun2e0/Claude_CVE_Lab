# Vulnerability Scan Report — `content-views-query-and-display-post-page` v4.5

- Generated: 2026-07-30 05:15:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d36cfc4f30037d933e3dd3468c48cfb273829b667b9636045bb653c054ebc7c8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 6 |
| 🔵 inconclusive_authgated | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 XSS — `admin/views/view.php:51` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/views/view.php
+++ b/admin/views/view.php
@@ -51 +51 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo apply_filters( PT_CV_PREFIX_ . 'view_actions', '<a class="btn btn-info pull-right" target="_blank" href="https://www.contentviewspro.com/pricing/?utm_source=client&utm_medium=view_header&utm_campaign=gopro">get Pro version</a>', $id ) ?>
```

### 🟡 XSS — `admin/views/view.php:78` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/views/view.php
+++ b/admin/views/view.php
@@ -78 +78 @@
+// FIX: esc_html( $options )   /* or esc_attr / wp_kses_post depending on context */
 echo PT_Options_Framework::do_settings( $options, $settings );
```

### 🟡 XSS — `admin/views/view.php:120` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/views/view.php
+++ b/admin/views/view.php
@@ -120 +120 @@
+// FIX: esc_html( $options )   /* or esc_attr / wp_kses_post depending on context */
 echo PT_Options_Framework::do_settings( $options, $settings );
```

### 🟡 XSS — `admin/views/view.php:507` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/views/view.php
+++ b/admin/views/view.php
@@ -507 +507 @@
+// FIX: esc_html( $options )   /* or esc_attr / wp_kses_post depending on context */
 echo PT_Options_Framework::do_settings( $options, $settings );
```

### 🟡 XSS — `admin/views/view.php:748` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/views/view.php
+++ b/admin/views/view.php
@@ -748 +748 @@
+// FIX: esc_html( $options )   /* or esc_attr / wp_kses_post depending on context */
 echo PT_Options_Framework::do_settings( $options, $settings );
```

### 🟡 DESERIALIZE — `includes/compatibility.php:345` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/compatibility.php
+++ b/includes/compatibility.php
@@ -345 +345 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 return unserialize( base64_decode( $data ) );
```

### 🔵 XSS — `includes/functions.php:1289` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1289 +1289 @@
+			// FIX: esc_html( $view_id )   /* or esc_attr / wp_kses_post depending on context */
 			echo PT_CV_Functions::view_process_settings( $view_id, $settings, array( 'page' => absint( $_POST[ 'page' ] ) ) );
```

---

```
======================================
Round Summary

Target:          content-views-query-and-display-post-page
Version:         4.5
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      <?php echo apply_filters( PT_CV_PREFIX_ . 'view_actions', '<a class="btn btn-inf
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
