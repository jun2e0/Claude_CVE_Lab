# Vulnerability Scan Report — `wp-post-signature` v0.4.1

- Generated: 2026-08-11 05:51:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fa656c00c0699c3f93a5c69d72df72451045561af98f9f968d445bb5091059ee`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 6 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `wp-post-signature-page.php:59` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp-post-signature-page.php
+++ b/wp-post-signature-page.php
@@ -59 +59 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option("wp_post_signature", maybe_serialize($wp_post_signature));
```

### 🟢 XSS — `wp-post-signature-page.php:222` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-post-signature-page.php
+++ b/wp-post-signature-page.php
@@ -222 +222 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <textarea cols="75" rows="5" name="signature_text"><?php echo stripslashes($this->getStr($current_signature, 'signature_text')); ?></textarea><br />
```

### 🟢 XSS — `wp-post-signature-page.php:228` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-post-signature-page.php
+++ b/wp-post-signature-page.php
@@ -228 +228 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <input type="radio" name="signature_pos" value="top" <?php if($this->getStr($current_signature, 'signature_pos') == 'top') { echo 'checked="checked"'; } ?> /><?php _e('Top', 'wp-post-signature'); ?>
```

### 🟢 XSS — `wp-post-signature-page.php:234` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-post-signature-page.php
+++ b/wp-post-signature-page.php
@@ -234 +234 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <input type="radio" name="signature_excerpt" value="yes" <?php if($this->getStr($current_signature, 'signature_excerpt') == 'yes') { echo 'checked="checked"'; } ?> /><?php _e('On', 'wp-post-signature'); ?>
```

### 🟢 XSS — `wp-post-signature-page.php:238` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-post-signature-page.php
+++ b/wp-post-signature-page.php
@@ -238 +238 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <input type="radio" name="signature_list_switch" value="yes" <?php if($this->getStr($current_signature, 'signature_list_switch') == 'yes') { echo 'checked="checked"'; } ?> /><?php _e('Yes', 'wp-post-signature'); ?>
```

### 🟢 PATH_TRAVERSAL — `wp-post-signature.php:189` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/wp-post-signature.php
+++ b/wp-post-signature.php
@@ -189 +189 @@
+// FIX: sanitize_file_name( basename( $optfile ) ) + base-dir containment check
 file_put_contents($optfile, $options);
```

## Cross-verified false positives

### ⚫ DESERIALIZE — `wp-post-signature-page.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/wp-post-signature-page.php
+++ b/wp-post-signature-page.php
@@ -37 +37 @@
+// FIX: json_decode($wp_post_signature) OR unserialize($wp_post_signature, ['allowed_classes' => false])
 $wp_post_signature = maybe_unserialize(get_option('wp_post_signature'));
```

### ⚫ DESERIALIZE — `wp-post-signature-page.php:209` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/wp-post-signature-page.php
+++ b/wp-post-signature-page.php
@@ -209 +209 @@
+// FIX: json_decode($wp_post_signature) OR unserialize($wp_post_signature, ['allowed_classes' => false])
 $wp_post_signature = maybe_unserialize(get_option('wp_post_signature'));
```

### ⚫ DESERIALIZE — `wp-post-signature.php:38` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/wp-post-signature.php
+++ b/wp-post-signature.php
@@ -38 +38 @@
+// FIX: json_decode($wp_post_signature) OR unserialize($wp_post_signature, ['allowed_classes' => false])
 $wp_post_signature = maybe_unserialize(get_option('wp_post_signature'));
```

### ⚫ DESERIALIZE — `wp-post-signature.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/wp-post-signature.php
+++ b/wp-post-signature.php
@@ -63 +63 @@
+// FIX: json_decode($wp_post_signature) OR unserialize($wp_post_signature, ['allowed_classes' => false])
 $wp_post_signature = maybe_unserialize(get_option('wp_post_signature'));
```

---

```
======================================
Round Summary

Target:          wp-post-signature
Version:         0.4.1
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 4
Root Cause:      update_option("wp_post_signature", maybe_serialize($wp_post_signature));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
