# Vulnerability Scan Report — `mybooktable` v3.6.3

- Generated: 2026-07-27 13:24:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `866c3389300021d4ef77e0fc907722e4d6c2928b6140b4d6e19d7eccb5fb4a93`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 5 |
| ⚫ likely_false_positive | 18 |

## Findings (candidates / confirmed)

### 🔵 XSS — `includes/buybuttons.php:619` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/buybuttons.php
+++ b/includes/buybuttons.php
@@ -619 +619 @@
+		// FIX: esc_html( $_REQUEST['data'] )   /* or esc_attr / wp_kses_post depending on context */
 		if(empty($_REQUEST['data'])) { die(); }
```

### 🔵 XSS — `includes/buybuttons.php:675` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/buybuttons.php
+++ b/includes/buybuttons.php
@@ -675 +675 @@
+		// FIX: esc_html( $_REQUEST['data'] )   /* or esc_attr / wp_kses_post depending on context */
 		if(empty($_REQUEST['data'])) { die(); }
```

### 🔵 XSS — `includes/buybuttons.php:741` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/buybuttons.php
+++ b/includes/buybuttons.php
@@ -741 +741 @@
+		// FIX: esc_html( $_REQUEST['data'] )   /* or esc_attr / wp_kses_post depending on context */
 		if(empty($_REQUEST['data'])) { die(); }
```

### 🔵 XSS — `includes/buybuttons.php:878` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/buybuttons.php
+++ b/includes/buybuttons.php
@@ -878 +878 @@
+		// FIX: esc_html( $_REQUEST['data'] )   /* or esc_attr / wp_kses_post depending on context */
 		if(empty($_REQUEST['data'])) { die(); }
```

### 🔵 XSS — `includes/metaboxes.php:586` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/metaboxes.php
+++ b/includes/metaboxes.php
@@ -586 +586 @@
+	// FIX: esc_html( $stores[$_REQUEST['store'] )   /* or esc_attr / wp_kses_post depending on context */
 	if(empty($stores[$_REQUEST['store']])) { die(); }
```

## Cross-verified false positives

### ⚫ SSRF — `includes/extras/goodreads.php:96` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/extras/goodreads.php
+++ b/includes/extras/goodreads.php
@@ -96 +96 @@
+// FIX: wp_http_validate_url( $raw_response ) + host allowlist before the request
 $raw_response = wp_remote_get($query, array('timeout' => 3, 'user-agent' => 'WordPress/'.$wp_version.'; '.get_bloginfo('url')));
```

### ⚫ XSS — `includes/admin_pages.php:200` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin_pages.php
+++ b/includes/admin_pages.php
@@ -200 +200 @@
+	// FIX: esc_html( $_REQUEST['mbt_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
 	if(!isset($_REQUEST['mbt_nonce']) || !wp_verify_nonce(sanitize_key($_REQUEST['mbt_nonce']), 'mbt-ajax-nonce')) { die(); }
```

### ⚫ XSS — `includes/admin_pages.php:208` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin_pages.php
+++ b/includes/admin_pages.php
@@ -208 +208 @@
+	// FIX: esc_html( $_REQUEST['mbt_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
 	if(!isset($_REQUEST['mbt_nonce']) || !wp_verify_nonce(sanitize_key($_REQUEST['mbt_nonce']), 'mbt-ajax-nonce')) { die(); }
```

### ⚫ XSS — `includes/admin_pages.php:210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin_pages.php
+++ b/includes/admin_pages.php
@@ -210 +210 @@
+		// FIX: esc_html( $_REQUEST['data'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo(wp_kses_post('<img src="'.mbt_style_url('bnn_button.png', sanitize_text_field(wp_unslash($_REQUEST['data']))).'" />'));
```

### ⚫ XSS — `includes/admin_pages.php:216` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin_pages.php
+++ b/includes/admin_pages.php
@@ -216 +216 @@
+	// FIX: esc_html( $_REQUEST['mbt_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
 	if(!isset($_REQUEST['mbt_nonce']) || !wp_verify_nonce(sanitize_key($_REQUEST['mbt_nonce']), 'mbt-ajax-nonce')) { die(); }
```

### ⚫ XSS — `includes/admin_pages.php:234` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin_pages.php
+++ b/includes/admin_pages.php
@@ -234 +234 @@
+	// FIX: esc_html( $_REQUEST['mbt_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
 	if(!isset($_REQUEST['mbt_nonce']) || !wp_verify_nonce(sanitize_key($_REQUEST['mbt_nonce']), 'mbt-ajax-nonce')) { die(); }
```

### ⚫ XSS — `includes/admin_pages.php:284` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin_pages.php
+++ b/includes/admin_pages.php
@@ -284 +284 @@
+			// FIX: esc_html( $_REQUEST['mbt_current_tab'] )   /* or esc_attr / wp_kses_post depending on context */
 			<!-- <input type="hidden" name="mbt_current_tab" id="mbt_current_tab" value="<?php //echo(wp_kses_post(isset($_REQUEST['mbt_current_tab'])?$_REQUEST['mbt_current_tab']:1)); ?>"> -->
```

### ⚫ XSS — `includes/extras/goodreads.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/extras/goodreads.php
+++ b/includes/extras/goodreads.php
@@ -33 +33 @@
+		// FIX: esc_html( $_REQUEST['mbt_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
 		if(!isset($_REQUEST['mbt_nonce']) || !wp_verify_nonce(sanitize_key($_REQUEST['mbt_nonce']), 'mbt-ajax-nonce')) { die(); }
```

### ⚫ XSS — `includes/metaboxes.php:223` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/metaboxes.php
+++ b/includes/metaboxes.php
@@ -223 +223 @@
+	// FIX: esc_html( $_REQUEST['mbt_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
 	if(!isset($_REQUEST['mbt_nonce']) || !wp_verify_nonce(sanitize_key($_REQUEST['mbt_nonce']), 'mbt-ajax-nonce')) { die(); }
```

### ⚫ XSS — `includes/metaboxes.php:224` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/metaboxes.php
+++ b/includes/metaboxes.php
@@ -224 +224 @@
+	// FIX: esc_html( $_REQUEST['image_id'] )   /* or esc_attr / wp_kses_post depending on context */
 	if(isset($_REQUEST['image_id'])) { echo(wp_kses_post(mbt_get_overview_image_preview(intval($_REQUEST['image_id'])))); }
```

### ⚫ XSS — `includes/metaboxes.php:235` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/metaboxes.php
+++ b/includes/metaboxes.php
@@ -235 +235 @@
+	// FIX: esc_html( $_REQUEST['mbt_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
 	if(!isset($_REQUEST['mbt_nonce']) || !wp_verify_nonce(sanitize_key($_REQUEST['mbt_nonce']), 'mbt-ajax-nonce')) { die(); }
```

### ⚫ XSS — `includes/metaboxes.php:245` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/metaboxes.php
+++ b/includes/metaboxes.php
@@ -245 +245 @@
+	// FIX: esc_html( $_REQUEST['mbt_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
 	if(!isset($_REQUEST['mbt_nonce']) || !wp_verify_nonce(sanitize_key($_REQUEST['mbt_nonce']), 'mbt-ajax-nonce')) { die(); }
```

### ⚫ XSS — `includes/metaboxes.php:247` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/metaboxes.php
+++ b/includes/metaboxes.php
@@ -247 +247 @@
+		// FIX: esc_html( $_REQUEST['data'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo(wp_kses_post(mbt_isbn_preview_feedback(sanitize_text_field(wp_unslash($_REQUEST['data'])))));
```

### ⚫ XSS — `includes/metaboxes.php:277` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/metaboxes.php
+++ b/includes/metaboxes.php
@@ -277 +277 @@
+	// FIX: esc_html( $_REQUEST['mbt_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
 	if(!isset($_REQUEST['mbt_nonce']) || !wp_verify_nonce(sanitize_key($_REQUEST['mbt_nonce']), 'mbt-ajax-nonce')) { die(); }
```

### ⚫ XSS — `includes/metaboxes.php:279` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/metaboxes.php
+++ b/includes/metaboxes.php
@@ -279 +279 @@
+		// FIX: esc_html( $_REQUEST['data'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo(wp_kses_post(mbt_asin_preview_feedback(sanitize_text_field(wp_unslash($_REQUEST['data'])))));
```

### ⚫ XSS — `includes/metaboxes.php:584` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/metaboxes.php
+++ b/includes/metaboxes.php
@@ -584 +584 @@
+	// FIX: esc_html( $_REQUEST['mbt_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
 	if(!isset($_REQUEST['mbt_nonce']) || !wp_verify_nonce(sanitize_key($_REQUEST['mbt_nonce']), 'mbt-ajax-nonce')) { die(); }
```

### ⚫ XSS — `includes/metaboxes.php:689` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/metaboxes.php
+++ b/includes/metaboxes.php
@@ -689 +689 @@
+	// FIX: esc_html( $_REQUEST['mbt_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
 	if(!isset($_REQUEST['mbt_nonce']) || !wp_verify_nonce(sanitize_key($_REQUEST['mbt_nonce']), 'mbt-ajax-nonce')) { die(); }
```

### ⚫ XSS — `includes/metaboxes.php:811` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/metaboxes.php
+++ b/includes/metaboxes.php
@@ -811 +811 @@
+	// FIX: esc_html( $_REQUEST['mbt_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
 	if(!isset($_REQUEST['mbt_nonce']) || !wp_verify_nonce(sanitize_key($_REQUEST['mbt_nonce']), 'mbt-ajax-nonce')) { die(); }
```

---

```
======================================
Round Summary

Target:          mybooktable
Version:         3.6.3
Finding:         xss via die/exit
Status:          inconclusive_authgated
Candidates:      5  FalsePositives(x-verified): 18
Root Cause:      if(empty($_REQUEST['data'])) { die(); }
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
