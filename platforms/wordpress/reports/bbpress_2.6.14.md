# Vulnerability Scan Report — `bbpress` v2.6.14

- Generated: 2026-07-29 12:05:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2d49af235ac9abd6ae501a5c51f0327c602c1aa2f9b393aa7dc37f2defadf3c8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/common/template.php:1361` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/common/template.php
+++ b/includes/common/template.php
@@ -1361 +1361 @@
+	// FIX: esc_html( $redirect_field )   /* or esc_attr / wp_kses_post depending on context */
 	echo apply_filters( 'bbp_redirect_to_field', $redirect_field, $redirect_to );
```

### 🟡 XSS — `includes/admin/classes/class-bbp-admin.php:960` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/classes/class-bbp-admin.php
+++ b/includes/admin/classes/class-bbp-admin.php
@@ -960 +960 @@
+// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 printf( esc_html__( '%1$s - %2$s', 'bbpress' ), bbp_get_topic_id( $post->ID ), bbp_get_topic_title( $post->ID ) . "\n" );
```

### 🟡 XSS — `includes/admin/classes/class-bbp-admin.php:1040` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/classes/class-bbp-admin.php
+++ b/includes/admin/classes/class-bbp-admin.php
@@ -1040 +1040 @@
+// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 printf( esc_html__( '%1$s - %2$s', 'bbpress' ), bbp_get_user_id( $user->ID ), bbp_get_user_nicename( $user->ID, array( 'force' => $user->user_nicename ) ) . "\n" );
```

### 🟡 SSRF — `includes/admin/classes/class-bbp-admin.php:1384` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/classes/class-bbp-admin.php
+++ b/includes/admin/classes/class-bbp-admin.php
@@ -1384 +1384 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get(
```

### 🟢 LFI — `includes/admin/tools/converter.php:90` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $platform)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/converter.php
+++ b/includes/admin/tools/converter.php
@@ -90 +90 @@
+// FIX: use an allowlist; validate_file($converter_file) and restrict to a known base dir
 @include_once $converter_file;
```

### ⚪ XSS — `includes/common/template.php:2636` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/common/template.php
+++ b/includes/common/template.php
@@ -2636 +2636 @@
+	// FIX: esc_html( $redirect_to )   /* or esc_attr / wp_kses_post depending on context */
 	echo bbp_get_logout_link( $redirect_to );
```

## Cross-verified false positives

### ⚫ XSS — `includes/common/template.php:1854` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/common/template.php
+++ b/includes/common/template.php
@@ -1854 +1854 @@
+	// FIX: esc_html( $_GET['reply_id'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" name="bbp_reply_id" id="bbp_reply_id"    value="<?php echo intval( $_GET['reply_id'] ); ?>" />
```

### ⚫ XSS — `includes/common/template.php:1868` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/common/template.php
+++ b/includes/common/template.php
@@ -1868 +1868 @@
+	// FIX: esc_html( $_GET['reply_id'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" name="bbp_reply_id" id="bbp_reply_id"    value="<?php echo intval( $_GET['reply_id'] ); ?>" />
```

---

```
======================================
Round Summary

Target:          bbpress
Version:         2.6.14
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 2
Root Cause:      echo apply_filters( 'bbp_redirect_to_field', $redirect_field, $redirect_to );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
