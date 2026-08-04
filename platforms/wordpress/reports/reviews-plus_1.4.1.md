# Vulnerability Scan Report — `reviews-plus` v1.4.1

- Generated: 2026-08-04 06:45:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7b6bfe1367913bd6174bc0c50c8c7e71e069c86de74aa668d122017126ce06eb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 10 |

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/admin-review-list.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/admin-review-list.php
+++ b/includes/admin-review-list.php
@@ -48 +48 @@
+						// FIX: wp_safe_redirect( wp_validate_redirect( $post_type, home_url() ) )
 						wp_redirect( admin_url( 'edit.php?page=ic_reviews_' . $post_type . '&p=' . $post_id . '&comment_status=' . $status . '&comment_type=ic_rev_' . $post_type ) );
```

### ⚫ OPEN_REDIRECT — `includes/admin-review-list.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/admin-review-list.php
+++ b/includes/admin-review-list.php
@@ -50 +50 @@
+						// FIX: wp_safe_redirect( wp_validate_redirect( $post_type, home_url() ) )
 						wp_redirect( admin_url( 'edit.php?post_type=' . $post_type . '&page=ic_reviews_' . $post_type . '&p=' . $post_id . '&comment_status=' . $status . '&comment_type=ic_rev_' . $post_type ) );
```

### ⚫ OPEN_REDIRECT — `includes/admin-review-list.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/admin-review-list.php
+++ b/includes/admin-review-list.php
@@ -53 +53 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $post_type, home_url() ) )
 					wp_redirect( admin_url( 'edit.php?post_type=' . $post_type . '&page=ic_reviews_' . $post_type . '&p=' . $post_id . '&comment_status=' . $status . '&comment_type=ic_rev' ) );
```

### ⚫ OPEN_REDIRECT — `includes/admin-review-list.php:423` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin-review-list.php
+++ b/includes/admin-review-list.php
@@ -423 +423 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER[ 'REQUEST_URI' ], home_url() ) )
 		wp_redirect( remove_query_arg( array( '_wp_http_referer', '_wpnonce' ), wp_unslash( $_SERVER[ 'REQUEST_URI' ] ) ) );
```

### ⚫ SQLI — `includes/admin-review-list.php:350` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-review-list.php
+++ b/includes/admin-review-list.php
@@ -350 +350 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $comment_ids )   /* never interpolate raw */
 			$comment_ids	 = $wpdb->get_col( $wpdb->prepare( "SELECT comment_ID FROM $wpdb->comments WHERE comment_approved = %s AND %s > comment_date_gmt", $comment_status, $delete_time ) );
```

### ⚫ XSS — `includes/admin-review-list.php:463` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-review-list.php
+++ b/includes/admin-review-list.php
@@ -463 +463 @@
+				// FIX: esc_html( $_REQUEST[ 's' ] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<span class="subtitle">' . sprintf( __( 'Search results for &#8220;%s&#8221;' ), wp_html_excerpt( esc_html( wp_unslash( $_REQUEST[ 's' ] ) ), 50, '&hellip;' ) ) . '</span>';
```

### ⚫ XSS — `includes/admin-review-list.php:551` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-review-list.php
+++ b/includes/admin-review-list.php
@@ -551 +551 @@
+			// FIX: esc_html( $comment_status )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="comment_status" value="<?php echo esc_attr( $comment_status ); ?>" />
```

### ⚫ XSS — `includes/admin-review-list.php:553` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-review-list.php
+++ b/includes/admin-review-list.php
@@ -553 +553 @@
+			// FIX: esc_html( $_GET[ 'page' ] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="page" value="<?php echo esc_attr( $_GET[ 'page' ] ) ?>" />
```

### ⚫ XSS — `includes/admin-review-list.php:555` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-review-list.php
+++ b/includes/admin-review-list.php
@@ -555 +555 @@
+			// FIX: esc_html( $_GET[ 'comment_type' ] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="comment_type" value="<?php echo esc_attr( $_GET[ 'comment_type' ] ) ?>" />
```

### ⚫ XSS — `includes/admin-review-list.php:562` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-review-list.php
+++ b/includes/admin-review-list.php
@@ -562 +562 @@
+				// FIX: esc_html( $_REQUEST[ 'paged' ] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="paged" value="<?php echo esc_attr( absint( $_REQUEST[ 'paged' ] ) ); ?>" />
```

---

```
======================================
Round Summary

Target:          reviews-plus
Version:         1.4.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 10
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
