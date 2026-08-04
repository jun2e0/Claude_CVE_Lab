# Vulnerability Scan Report — `xili-tidy-tags` v1.12.06

- Generated: 2026-08-04 01:08:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c71701329886e5476aa95f289859fcdbcedfd12e3784ca27c2bd0442f4247c15`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `xili-includes/class-xili-tidy-tags-admin.php:497` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/xili-includes/class-xili-tidy-tags-admin.php
+++ b/xili-includes/class-xili-tidy-tags-admin.php
@@ -497 +497 @@
+		// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 		$this->uncheckedtags = ( isset( $_POST['xili_uncheckedtags'] ) && 'include' == $_POST['xili_uncheckedtags'] ) ? true : false;
```

### 🟢 XSS — `xili-includes/class-xili-tidy-tags-admin.php:385` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/xili-includes/class-xili-tidy-tags-admin.php
+++ b/xili-includes/class-xili-tidy-tags-admin.php
@@ -385 +385 @@
+// FIX: esc_html( $themessages[ $msg ] )   /* or esc_attr / wp_kses_post depending on context */
 <div id="message" class="updated fade"><p><?php echo $themessages[ $msg ]; ?></p></div>
```

### 🟢 XSS — `xili-includes/class-xili-tidy-tags-admin.php:604` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/xili-includes/class-xili-tidy-tags-admin.php
+++ b/xili-includes/class-xili-tidy-tags-admin.php
@@ -604 +604 @@
+// FIX: esc_html( $themessages[ $msg ] )   /* or esc_attr / wp_kses_post depending on context */
 <div id="message" class="updated fade"><p><?php echo $themessages[ $msg ]; ?></p></div>
```

### 🔵 CONTENT_DELETE — `xili-includes/class-xili-tidy-tags-admin.php:283` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_term`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_delete_term, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/xili-includes/class-xili-tidy-tags-admin.php
+++ b/xili-includes/class-xili-tidy-tags-admin.php
@@ -283 +283 @@
+				// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 				wp_delete_term( $term, $this->tidy_taxonomy ); // 1.8.1
```

### ⚪ XSS — `xili-includes/class-xili-tidy-tags-admin.php:1471` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/xili-includes/class-xili-tidy-tags-admin.php
+++ b/xili-includes/class-xili-tidy-tags-admin.php
@@ -1471 +1471 @@
+		// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 		<p><?php echo $message; ?></p>
```

### ⚪ XSS — `xili-includes/class-xili-tidy-tags-admin.php:1730` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/xili-includes/class-xili-tidy-tags-admin.php
+++ b/xili-includes/class-xili-tidy-tags-admin.php
@@ -1730 +1730 @@
+		// FIX: esc_html( $action )   /* or esc_attr / wp_kses_post depending on context */
 		<h2 id="addgroup" <?php if ( $action == 'delete' ) echo 'style="color:#FF1111;"'; ?>><?php echo $formtitle; ?></h2>
```

### ⚪ XSS — `xili-includes/class-xili-tidy-tags-admin.php:2361` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/xili-includes/class-xili-tidy-tags-admin.php
+++ b/xili-includes/class-xili-tidy-tags-admin.php
@@ -2361 +2361 @@
+			// FIX: esc_html( $emessage )   /* or esc_attr / wp_kses_post depending on context */
 			<p><strong><?php echo $emessage; ?></strong></p>
```

## Cross-verified false positives

### ⚫ XSS — `xili-includes/class-xili-tidy-tags-admin.php:2078` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/xili-includes/class-xili-tidy-tags-admin.php
+++ b/xili-includes/class-xili-tidy-tags-admin.php
@@ -2078 +2078 @@
+			// FIX: esc_html( $tagsnamelike )   /* or esc_attr / wp_kses_post depending on context */
 			<input name="tagsnamelike" id="tagsnamelike" type="text" value="<?php echo esc_attr( $tagsnamelike ); ?>" /><br />
```

### ⚫ XSS — `xili-includes/class-xili-tidy-tags-admin.php:2081` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/xili-includes/class-xili-tidy-tags-admin.php
+++ b/xili-includes/class-xili-tidy-tags-admin.php
@@ -2081 +2081 @@
+			// FIX: esc_html( $tagsnamesearch )   /* or esc_attr / wp_kses_post depending on context */
 			<input name="tagsnamesearch" id="tagsnamesearch" type="text" value="<?php echo esc_attr( $tagsnamesearch ); ?>" /><br /><br />
```

---

```
======================================
Round Summary

Target:          xili-tidy-tags
Version:         1.12.06
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 2
Root Cause:      $this->uncheckedtags = ( isset( $_POST['xili_uncheckedtags'] ) && 'include' == $
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
