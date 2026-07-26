# Vulnerability Scan Report — `cornerstone` v0.8.1

- Generated: 2026-07-26 06:42:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a0a904c7f52e5cbd306e448d0dcc84bbbcedad5ec1af490fad180d5d31b453be`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/class.content_utilities.php:876` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class.content_utilities.php
+++ b/includes/class.content_utilities.php
@@ -876 +876 @@
+// FIX: esc_html( $page_links_text )   /* or esc_attr / wp_kses_post depending on context */
 ); echo $page_links_text; ?></div>
```

### 🟢 OPEN_REDIRECT — `includes/class.content_utilities.php:477` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/class.content_utilities.php
+++ b/includes/class.content_utilities.php
@@ -477 +477 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $edit_uri, home_url() ) )
 wp_redirect($edit_uri);
```

### 🟢 XSS — `includes/class.content_utilities.php:785` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class.content_utilities.php
+++ b/includes/class.content_utilities.php
@@ -785 +785 @@
+// FIX: esc_html( $status_links )   /* or esc_attr / wp_kses_post depending on context */
 echo implode( " |</li>\n", $status_links ) . '</li>';
```

### ⚪ XSS — `includes/class.content_utilities.php:934` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class.content_utilities.php
+++ b/includes/class.content_utilities.php
@@ -934 +934 @@
+			// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="cnr[content_type]" id="cnr[content_type]" value="<?php echo $type->id; ?>" />
```

## Cross-verified false positives

### ⚫ SQLI — `includes/class.content_utilities.php:687` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.content_utilities.php
+++ b/includes/class.content_utilities.php
@@ -687 +687 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 		$count = $wpdb->get_results( $wpdb->prepare( $query, $type ), ARRAY_A );
```

### ⚫ SQLI — `includes/class.content_utilities.php:731` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.content_utilities.php
+++ b/includes/class.content_utilities.php
@@ -731 +731 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $user_posts_count )   /* never interpolate raw */
 			$user_posts_count = $wpdb->get_var( $wpdb->prepare("SELECT COUNT(1) FROM $wpdb->posts p JOIN $wpdb->postmeta m ON m.post_id = p.id WHERE m.meta_key = '_cnr_post_type' AND m.meta_value = %s AND p.post_status != 'trash' AND p.post_author = %d", $type->get_meta_value(), $current_user->ID) );
```

### ⚫ XSS — `includes/class.media.php:323` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.media.php
+++ b/includes/class.media.php
@@ -323 +323 @@
+				// FIX: esc_html( $var )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="' . esc_attr( $var ) . '" id="' . esc_attr( $var ) . '" value="' . esc_attr( $_REQUEST[$var] ) . '" />';
```

---

```
======================================
Round Summary

Target:          cornerstone
Version:         0.8.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 3
Root Cause:      ); echo $page_links_text; ?></div>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
