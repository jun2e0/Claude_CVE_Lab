# Vulnerability Scan Report — `wp-worthy` v1.7.5-698baaf

- Generated: 2026-08-30 23:35:21Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0433430fcc80591fad294bbebe6bbf5bc4b3b520d001011ca207612320212be9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 14 |
| 🟡 likely_true_positive_semgrep | 15 |
| 🔶 axis_review | 29 |
| 🧭 sweep_review | 2 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `wp-worthy.php:5533` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -5533 +5533 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       update_option ('wp-worthy-enable-account-sharing', (isset ($_REQUEST ['wp-worthy-enable-account-sharing']) ? intval ($_REQUEST ['wp-worthy-enable-account-sharing']) % 2 : 0));
```

### 🟠 OPTIONS_WRITE — `wp-worthy.php:5534` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -5534 +5534 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       update_option ('wp-worthy-default-account', intval ($_REQUEST ['wp-worthy-default-account']));
```

### 🟠 OPTIONS_WRITE — `wp-worthy.php:5535` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -5535 +5535 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       update_option ('wp-worthy-enable-burn', (isset ($_REQUEST ['wp-worthy-enable-burn']) ? (int)$_REQUEST ['wp-worthy-enable-burn'] % 2 : 0));
```

### 🟠 OPTIONS_WRITE — `wp-worthy.php:5536` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -5536 +5536 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       update_option ('wp-worthy-enable-webarea', (isset ($_REQUEST ['wp-worthy-enable-webarea']) ? intval ($_REQUEST ['wp-worthy-enable-webarea']) % 2 : 0));
```

### 🟠 OPTIONS_WRITE — `wp-worthy.php:5537` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -5537 +5537 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       update_option ('wp-worthy-overlong-titles', intval ($_REQUEST ['wp-worthy-overlong-titles']));
```

### 🟠 OPTIONS_WRITE — `wp-worthy.php:5561` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -5561 +5561 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       update_option ('wp-worthy-embed-on-feed', (isset ($_REQUEST ['wp-worthy-embed-on-feed']) ? intval ($_REQUEST ['wp-worthy-embed-on-feed']) %2 : 0));
```

### 🟠 OPTIONS_WRITE — `wp-worthy.php:5562` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -5562 +5562 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       update_option ('wp-worthy-embed-on-rest', (isset ($_REQUEST ['wp-worthy-embed-on-rest']) ? intval ($_REQUEST ['wp-worthy-embed-on-rest']) %2 : 0));
```

### 🟠 OPTIONS_WRITE — `wp-worthy.php:5563` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -5563 +5563 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       update_option ('wp-worthy-embed-on-export', (isset ($_REQUEST ['wp-worthy-embed-on-export']) ? intval ($_REQUEST ['wp-worthy-embed-on-export']) % 2 : 0));
```

### 🟠 OPTIONS_WRITE — `wp-worthy.php:5564` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -5564 +5564 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       update_option ('wp-worthy-marker-position', intval ($_REQUEST ['wp-worthy-marker-position']), true);
```

### 🟠 OPTIONS_WRITE — `wp-worthy.php:5565` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -5565 +5565 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       update_option ('wp-worthy-lazy-loading', (isset ($_REQUEST ['wp-worthy-lazy-loading']) ? (int)$_REQUEST ['wp-worthy-lazy-loading'] % 3 : self::LAZY_LOADING_DEFAULT));
```

### 🟠 OPTIONS_WRITE — `wp-worthy.php:5567` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -5567 +5567 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       update_option ('wp-worthy-locale-filter', sanitize_text_field ($_REQUEST ['wp-worthy-locale-filter']));
```

### 🟠 XSS — `wp-worthy.php:8350` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -8350 +8350 @@
+        // FIX: esc_html( $Result ['PaymentURL'] )   /* or esc_attr / wp_kses_post depending on context */
         exit (wp_redirect ($Result ['PaymentURL']));
```

### 🟠 OPEN_REDIRECT — `wp-worthy.php:8350` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -8350 +8350 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $Result ['PaymentURL'], home_url() ) )
         exit (wp_redirect ($Result ['PaymentURL']));
```

### 🟠 XSS — `wp-worthy.php:8352` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -8352 +8352 @@
+      // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
       exit (wp_redirect ($this->linkSection ($this::ADMIN_SECTION_PREMIUM, array ('shopping' => 'isfun', 'displayStatus' => 'paymentError', 'Error' => $Result ['Message']))));
```

### 🟡 SQLI — `table/markers.php:678` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/table/markers.php
+++ b/table/markers.php
@@ -678 +678 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->items = $GLOBALS ['wpdb']->get_results ($listQuery);
```

### 🟡 SQLI — `table/markers.php:682` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/table/markers.php
+++ b/table/markers.php
@@ -682 +682 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $recordCount )   /* never interpolate raw */
 $recordCount = $GLOBALS ['wpdb']->get_var (
```

### 🟡 SQLI — `table/posts.php:783` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/table/posts.php
+++ b/table/posts.php
@@ -783 +783 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->items = $GLOBALS ['wpdb']->get_results (
```

### 🟡 XSS — `wp-worthy.php:3517` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -3517 +3517 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo '<li>', $this->getPostAdminLink ($postID ['postid'], $postID ['siteid']), '<br />', __ (esc_html ($errorMessage), $this->textDomain), '</li>';
```

### 🟡 XSS — `wp-worthy.php:4319` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -4319 +4319 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo '<li>', $this->getPostAdminLink ($postID ['postid'], $postID ['siteid']), '</li>';
```

### 🟡 XSS — `wp-worthy.php:4352` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -4352 +4352 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo '<li>', $this->getPostAdminLink ($postID ['postid'], $postID ['siteid']), '<br />', esc_html ($errorMessage), '</li>';
```

### 🟡 XSS — `wp-worthy.php:4376` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -4376 +4376 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo '<li>', $this->packPostID ($postID), '</li>';
```

### 🟡 XSS — `wp-worthy.php:4452` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -4452 +4452 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo
```

### 🟡 SQLI — `wp-worthy.php:4465` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -4465 +4465 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $markerStatus )   /* never interpolate raw */
 $markerStatus = $GLOBALS ['wpdb']->get_row (
```

### 🟡 XSS — `wp-worthy.php:4491` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -4491 +4491 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo
```

### 🟡 XSS — `wp-worthy.php:4547` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -4547 +4547 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo
```

### 🟡 SQLI — `wp-worthy.php:6104` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -6104 +6104 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $reportPixels )   /* never interpolate raw */
 $reportPixels = $GLOBALS ['wpdb']->get_results (
```

### 🟡 SQLI — `wp-worthy.php:6125` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -6125 +6125 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $reportPixels )   /* never interpolate raw */
 $reportPixels = $GLOBALS ['wpdb']->get_results (
```

### 🟡 XSS — `wp-worthy.php:6184` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -6184 +6184 @@
+// FIX: esc_html( $reportPixel )   /* or esc_attr / wp_kses_post depending on context */
 echo implode (';', get_object_vars ($reportPixel)), "\r\n";
```

### 🟡 SQLI — `wp-worthy.php:6772` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -6772 +6772 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $reindexPosts )   /* never interpolate raw */
 while (count ($reindexPosts = $GLOBALS ['wpdb']->get_results ($reindexQuery . ' LIMIT ' . $postOffset . ',' . $postsPerRound)) > 0) {
```

### 🔵 FILE_DELETE — `wp-worthy.php:5323` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches unlink, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -5323 +5323 @@
+        // FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
         @unlink ($_FILES ['wp-worthy-marker-file']['tmp_name']);
```

### ⚪ LFI — `wp-worthy.php:7082` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -7082 +7082 @@
+        // FIX: use an allowlist; validate_file($html) and restrict to a known base dir
         if (($html = file_get_contents ($url, false, $ctx)) === false)
```

### ⚪ LFI — `wp-worthy.php:7124` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -7124 +7124 @@
+          // FIX: use an allowlist; validate_file($html) and restrict to a known base dir
           if (($html = file_get_contents ($url, false, $ctx)) === false)
```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:5374` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler saveSettingsPersonal is [NO-GUARD | HIGH] with guard=admin_post_wp-worthy-settings-personal and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:5422` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler saveSettingsSharing is [NO-GUARD | HIGH] with guard=admin_post_wp-worthy-settings-sharing and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:5457` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler saveSettingsPublisher is [NO-GUARD | HIGH] with guard=admin_post_wp-worthy-settings-publisher and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:5482` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler saveUserPostSettings is [NO-GUARD | HIGH] with guard=admin_post_wp-worthy-post-types and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:5705` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler setOrphanedAdopter is [NO-GUARD | HIGH] with guard=admin_post_wp-worthy-set-orphaned and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:5738` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler importMarkers is [NO-GUARD | HIGH] with guard=admin_post_wp-worthy-import-csv and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:5861` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler importClaimMarkers is [NO-GUARD | HIGH+SENSITIVE] with guard=admin_post_wp-worthy-claim-and-import-csv and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:6198` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler exportUnusedMarkers is [NO-GUARD | HIGH] with guard=admin_post_wp-worthy-export-csv and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:6272` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler migratePostsPreview is [NO-GUARD | HIGH] with guard=admin_post_wp-worthy-migrate-preview and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:6499` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler migratePostsBulk is [NO-GUARD | HIGH] with guard=admin_post_wp-worthy-bulk-migrate and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:6342` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler migratePosts is [NO-GUARD | HIGH] with guard=admin_post_wp-worthy-migrate and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:6605` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler searchPrivateMarkers is [NO-GUARD | HIGH] with guard=admin_post_wp-worthy-marker-inquiry and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:6689` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler reindexPosts is [NO-GUARD | HIGH] with guard=admin_post_wp-worthy-reindex and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:6809` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler assignPosts is [NO-GUARD | HIGH] with guard=admin_post_wp-worthy-bulk-assign and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:6868` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ignorePosts is [NO-GUARD | HIGH] with guard=admin_post_wp-worthy-bulk-ignore and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:6912` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler burnPostPixel is [NO-GUARD | HIGH] with guard=admin_post_wp-worthy-bulk-burn-post-pixel and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:7148` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler doFeedback is [NO-GUARD | HIGH+SENSITIVE] with guard=admin_post_wp-worthy-feedback and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:7500` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler premiumSignup is [NO-GUARD | HIGH+SENSITIVE] with guard=admin_post_wp-worthy-premium-signup and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:7614` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler premiumSyncStatus is [NO-GUARD | HIGH] with guard=admin_post_wp-worthy-premium-sync-status and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:7634` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `runtime-decided call`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler premiumSyncPixels is [NO-GUARD | HIGH] with guard=admin_post_wp-worthy-premium-sync-pixels and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:7668` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler premiumImportMarkers is [NO-GUARD | HIGH+SENSITIVE] with guard=admin_post_wp-worthy-premium-import and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:7798` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler premiumImportPrivate is [NO-GUARD | HIGH+SENSITIVE] with guard=admin_post_wp-worthy-premium-import-private and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:7896` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler premiumCreateWebareas is [NO-GUARD | HIGH+SENSITIVE] with guard=admin_post_wp-worthy-premium-create-webareas and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:8041` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler premiumReportPosts is [NO-GUARD | HIGH+SENSITIVE] with guard=admin_post_wp-worthy-premium-report-posts and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:8363` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler premiumDebugSetServer is [NO-GUARD | HIGH] with guard=admin_post_wp-worthy-premium-select-server and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:7451` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler premiumDebugDropSession is [NO-GUARD | HIGH] with guard=admin_post_wp-worthy-premium-drop-session and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:7470` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler premiumDropRegistration is [NO-GUARD | HIGH] with guard=admin_post_wp-worthy-premium-drop-registration and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:8260` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler premiumPurchase is [NO-GUARD | HIGH+SENSITIVE] with guard=admin_post_wp-worthy-premium-purchase and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wp-worthy.php:2274` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler dismissUnknownPixels is [NO-GUARD | HIGH] with guard=admin_post_wp-worthy-dismiss-unknown-reportable-pixels and no capability check

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `wp-worthy.php:6029` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `admin_post_wp-worthy-report-csv -> reportMarkers`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point admin_post_wp-worthy-report-csv reaches reportMarkers() with NO authorization guard, and that path touches hasPremium() -> isPremium() -> refreshStatus() -> credential meta. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `wp-worthy.php:7634` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `admin_post_wp-worthy-premium-sync-pixels -> premiumSyncPixels`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point admin_post_wp-worthy-premium-sync-pixels reaches premiumSyncPixels() with NO authorization guard, and that path touches hasPremium() -> isPremium() -> refreshStatus() -> credential meta. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `wp-worthy.php:5134` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -5134 +5134 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER ['REQUEST_URI'], home_url() ) )
         wp_redirect (remove_query_arg (array ('_wp_http_referer', '_wpnonce'), wp_unslash ($_SERVER ['REQUEST_URI'])));
```

### ⚫ OPEN_REDIRECT — `wp-worthy.php:5694` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -5694 +5694 @@
+      // FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
       wp_redirect ($this->linkSection ($this::ADMIN_SECTION_ADMIN, array ('displayStatus' => 'shareAndMigrateDone', 'mode' => $_REQUEST ['wp-worthy-admin-share-mode'], 'count' => $Count)));
```

### ⚫ OPEN_REDIRECT — `wp-worthy.php:8028` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -8028 +8028 @@
+      // FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
       wp_redirect ($this->linkSection ($this::ADMIN_SECTION_PREMIUM, $_REQUEST));
```

### ⚫ OPEN_REDIRECT — `wp-worthy.php:8352` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -8352 +8352 @@
+      // FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
       exit (wp_redirect ($this->linkSection ($this::ADMIN_SECTION_PREMIUM, array ('shopping' => 'isfun', 'displayStatus' => 'paymentError', 'Error' => $Result ['Message']))));
```

### ⚫ PATH_TRAVERSAL — `wp-worthy.php:5323` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches unlink, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -5323 +5323 @@
+        // FIX: sanitize_file_name( basename( $_FILES ['wp-worthy-marker-file'] ) ) + base-dir containment check
         @unlink ($_FILES ['wp-worthy-marker-file']['tmp_name']);
```

### ⚫ XSS — `table/posts.php:881` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/table/posts.php
+++ b/table/posts.php
@@ -881 +881 @@
+            // FIX: esc_html( $postType )   /* or esc_attr / wp_kses_post depending on context */
             echo '<option value="', esc_attr ($postType->name), '"', (isset ($_REQUEST ['wp-worthy-filter-post-type']) && ($_REQUEST ['wp-worthy-filter-post-type'] == $postType->name) ? ' selected="1"' : ''), '>', esc_html ($postType->labels->name), '</option>';
```

### ⚫ XSS — `wp-worthy.php:2152` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-worthy.php
+++ b/wp-worthy.php
@@ -2152 +2152 @@
+      // FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
       echo '<br /><a href="', esc_attr ($url . intval ($GLOBALS ['post']->ID)), '">', __ ('Assign marker', $this->textDomain), '</a>';
```

---

```
======================================
Round Summary

Target:          wp-worthy
Version:         1.7.5-698baaf
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      63  FalsePositives(x-verified): 7
Root Cause:      update_option ('wp-worthy-enable-account-sharing', (isset ($_REQUEST ['wp-worthy
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
