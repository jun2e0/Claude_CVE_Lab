# Vulnerability Scan Report — `comment-notifier-no-spammers` v1.5.8

- Generated: 2026-08-13 06:21:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `251514cd0fa1f9ae833b0276b239ddbfa10e41e35f57e3cb2c25b55cc8552b57`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🔵 inconclusive_authgated | 7 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🔵 SQLI — `options.php:58` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 3 engines agree input reaches wpdb->query, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -58 +58 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query($query);
```

### 🔵 XSS — `options.php:124` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -124 +124 @@
+					// FIX: esc_html( $options['checkbox'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="checkbox" name="options[checkbox]" value="1" <?php echo empty( $options['checkbox'] ) ? '' : 'checked'; ?> />
```

### 🔵 XSS — `options.php:140` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -140 +140 @@
+					// FIX: esc_html( $options['checked'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="checkbox" name="options[checked]" value="1" <?php echo isset( $options['checked'] ) ? 'checked' : ''; ?> />
```

### 🔵 XSS — `options.php:224` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -224 +224 @@
+					// FIX: esc_html( $options['ty_enabled'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="checkbox" name="options[ty_enabled]" value="1" <?php echo isset( $options['ty_enabled'] ) ? 'checked' : ''; ?> />
```

### 🔵 XSS — `options.php:254` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -254 +254 @@
+					// FIX: esc_html( $options['theme_compat'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="checkbox" name="options[theme_compat]" value="1" <?php echo isset( $options['theme_compat'] ) ? 'checked' : ''; ?> />
```

### 🔵 XSS — `options.php:283` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -283 +283 @@
+					// FIX: esc_html( $options['disable_css'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="checkbox" name="options[disable_css]" value="1" <?php echo isset($options['disable_css']) ? 'checked' : ''; ?> />
```

### 🔵 XSS — `options.php:291` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -291 +291 @@
+					// FIX: esc_html( $options['delete_data'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="checkbox" name="options[delete_data]" value="1" <?php echo isset( $options['delete_data'] ) ? 'checked' : ''; ?> />
```

### 🔶 SQL_INJECTION — `options.php:58` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $query reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `comment-notifier-no-spammers.php:395` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/comment-notifier-no-spammers.php
+++ b/comment-notifier-no-spammers.php
@@ -395 +395 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 	$wpdb->query($wpdb->prepare("delete from " . $wpdb->prefix . "comment_notifier where id=%d and token=%s", $id, $token));
```

### ⚫ XSS — `options.php:153` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -153 +153 @@
+					// FIX: esc_html( $options['name'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input name="options[name]" id="from_name" type="text" size="50" value="<?php echo htmlspecialchars($options['name']) ?>"/>
```

### ⚫ XSS — `options.php:160` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -160 +160 @@
+					// FIX: esc_html( $options['from'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input name="options[from]" id="from_email" type="text" size="50" value="<?php echo htmlspecialchars($options['from']) ?>"/>
```

### ⚫ XSS — `options.php:166` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -166 +166 @@
+					// FIX: esc_html( $options['subject'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input name="options[subject]" id="subject" type="text" size="70" value="<?php echo htmlspecialchars($options['subject']) ?>"/>
```

### ⚫ XSS — `options.php:177` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -177 +177 @@
+					// FIX: esc_html( $options['message'] )   /* or esc_attr / wp_kses_post depending on context */
 					<textarea name="options[message]" id="message" wrap="off" rows="10" style="width: 100%"><?php echo htmlspecialchars( $options['message'] ) ?></textarea>
```

---

```
======================================
Round Summary

Target:          comment-notifier-no-spammers
Version:         1.5.8
Finding:         sqli via wpdb->query
Status:          inconclusive_authgated
Candidates:      8  FalsePositives(x-verified): 5
Root Cause:      $wpdb->query($query);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
