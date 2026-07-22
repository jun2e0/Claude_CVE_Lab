# Vulnerability Scan Report — `wp-to-twitter` v5.0.9

- Generated: 2026-07-22 08:58:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e1f8d13ed8e96071ec334150a16574103489cc3ee45765d39993dda6b44d3580`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 LFI — `wp-to-twitter-shorteners.php:171` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/wp-to-twitter-shorteners.php
+++ b/wp-to-twitter-shorteners.php
@@ -171 +171 @@
+// FIX: use an allowlist; validate_file($ypath) and restrict to a known base dir
 require_once dirname( $ypath ) . '/load-yourls.php';
```

### 🟢 LFI — `wp-to-twitter-shorteners.php:381` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $remote/$short_url); second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/wp-to-twitter-shorteners.php
+++ b/wp-to-twitter-shorteners.php
@@ -381 +381 @@
+// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 require_once dirname( get_option( 'yourlspath' ) ) . '/load-yourls.php';
```

### ⚪ LFI — `services/x/class-wp-oauth.php:420` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/services/x/class-wp-oauth.php
+++ b/services/x/class-wp-oauth.php
@@ -420 +420 @@
+						// FIX: use an allowlist; validate_file($post_input) and restrict to a known base dir
 						file_get_contents( self::$post_input )
```

## Cross-verified false positives

### ⚫ XSS — `wp-to-twitter-manager.php:1131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-to-twitter-manager.php
+++ b/wp-to-twitter-manager.php
@@ -1131 +1131 @@
+		// FIX: esc_html( $service )   /* or esc_attr / wp_kses_post depending on context */
 		<label for='wpt_<?php echo esc_attr( $service ); ?>_length'><?php esc_html_e( 'Maximum Status Length', 'wp-to-twitter' ); ?></label>
```

### ⚫ XSS — `wp-to-twitter-manager.php:1132` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-to-twitter-manager.php
+++ b/wp-to-twitter-manager.php
@@ -1132 +1132 @@
+		// FIX: esc_html( $field_max )   /* or esc_attr / wp_kses_post depending on context */
 		<input type='number' min='0' max='<?php echo absint( $field_max ); ?>' step='1' value='<?php echo absint( $update_length ); ?>' id='wpt_<?php echo esc_attr( $service ); ?>_length' aria-describedby='maxlengthwarning' name='wpt_<?php echo esc_attr( $service ); ?>_length' />
```

---

```
======================================
Round Summary

Target:          wp-to-twitter
Version:         5.0.9
Finding:         lfi via include/require
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 2
Root Cause:      require_once dirname( $ypath ) . '/load-yourls.php';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
