# Vulnerability Scan Report — `google-authenticator` v0.55

- Generated: 2026-07-24 07:20:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `351bf899867c5516037e6184fa7391b2b96cc6c627f0678fc3651e2eeb918d12`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 4 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🔵 XSS — `google-authenticator.php:737` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/google-authenticator.php
+++ b/google-authenticator.php
@@ -737 +737 @@
+		// FIX: esc_html( $GA_enabled )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<input name=\"GA_enabled\" id=\"GA_enabled\" class=\"tog\" type=\"checkbox\"" . checked( $GA_enabled, 'enabled', false ) . "/>\n";
```

### 🔵 XSS — `google-authenticator.php:746` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/google-authenticator.php
+++ b/google-authenticator.php
@@ -746 +746 @@
+		// FIX: esc_html( $GA_relaxedmode )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<input name=\"GA_relaxedmode\" id=\"GA_relaxedmode\" class=\"tog\" type=\"checkbox\"" . checked( $GA_relaxedmode, 'enabled', false ) . "/><span class=\"description\">" . __( ' Relaxed mode allows for more time drifting on your phone clock (&#177;4 min).', 'google-authenticator' ) . "</span>\n";
```

### 🔵 XSS — `google-authenticator.php:789` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/google-authenticator.php
+++ b/google-authenticator.php
@@ -789 +789 @@
+		// FIX: esc_html( $GA_pwdenabled )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<input name=\"GA_pwdenabled\" id=\"GA_pwdenabled\" class=\"tog\" type=\"checkbox\"" . checked( $GA_pwdenabled, 'enabled', false ) . "/><span class=\"description\">".__(' Enabling an App password will decrease your overall login security.','google-authenticator')."</span>\n";
```

### 🔵 XSS — `google-authenticator.php:796` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/google-authenticator.php
+++ b/google-authenticator.php
@@ -796 +796 @@
+		// FIX: esc_html( $GA_password )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<input name=\"GA_password\" id=\"GA_password\" readonly=\"readonly\" value=\"".$GA_password."\" type=\"text\" size=\"25\" />";
```

### ⚪ XSS — `google-authenticator.php:956` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/google-authenticator.php
+++ b/google-authenticator.php
@@ -956 +956 @@
+	// FIX: esc_html( $GA_hidefromuser )   /* or esc_attr / wp_kses_post depending on context */
 	echo "<div><input name=\"GA_hidefromuser\" id=\"GA_hidefromuser\"  class=\"tog\" type=\"checkbox\"" . checked( $GA_hidefromuser, 'enabled', false ) . "/>\n";
```

### ⚪ XSS — `google-authenticator.php:963` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/google-authenticator.php
+++ b/google-authenticator.php
@@ -963 +963 @@
+	// FIX: esc_html( $GA_enabled )   /* or esc_attr / wp_kses_post depending on context */
 	echo "<div><input name=\"GA_enabled\" id=\"GA_enabled\"  class=\"tog\" type=\"checkbox\"" . checked( $GA_enabled, 'enabled', false ) . "/>\n";
```

## Cross-verified false positives

### ⚫ XSS — `google-authenticator.php:657` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/google-authenticator.php
+++ b/google-authenticator.php
@@ -657 +657 @@
+		// FIX: esc_html( $_REQUEST['log'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="log" value="<?php echo esc_attr( isset( $_REQUEST['log'] ) ? $_REQUEST['log'] : '' ); ?>" />
```

### ⚫ XSS — `google-authenticator.php:658` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/google-authenticator.php
+++ b/google-authenticator.php
@@ -658 +658 @@
+		// FIX: esc_html( $_REQUEST['pwd'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="pwd" value="<?php echo esc_attr( isset( $_REQUEST['pwd'] ) ? $_REQUEST['pwd'] : '' ); ?>" />
```

### ⚫ XSS — `google-authenticator.php:659` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/google-authenticator.php
+++ b/google-authenticator.php
@@ -659 +659 @@
+		// FIX: esc_html( $_REQUEST['wp-submit'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="wp-submit" value="<?php echo esc_attr( isset( $_REQUEST['wp-submit'] ) ? $_REQUEST['wp-submit'] : '' ); ?>" />
```

### ⚫ XSS — `google-authenticator.php:667` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/google-authenticator.php
+++ b/google-authenticator.php
@@ -667 +667 @@
+			// FIX: esc_html( $redirect_to )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="redirect_to" value="<?php echo esc_attr($redirect_to); ?>" />
```

---

```
======================================
Round Summary

Target:          google-authenticator
Version:         0.55
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      6  FalsePositives(x-verified): 4
Root Cause:      echo "<input name=\"GA_enabled\" id=\"GA_enabled\" class=\"tog\" type=\"checkbox
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
