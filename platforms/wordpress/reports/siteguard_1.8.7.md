# Vulnerability Scan Report — `siteguard` v1.8.7

- Generated: 2026-07-23 01:35:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c445120be8793e5f3830288966a6a2f281945dcacfa9e09cf287cf72162b9829`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟢 HEADER_INJECTION — `admin/siteguard-menu-login-history.php:52` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $value)]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/admin/siteguard-menu-login-history.php
+++ b/admin/siteguard-menu-login-history.php
@@ -52 +52 @@
+// FIX: strip CR/LF and sanitize before header( $name )
 setcookie( $name, $value, [
```

### 🟢 HEADER_INJECTION — `admin/siteguard-menu-login-history.php:60` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $value)]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/admin/siteguard-menu-login-history.php
+++ b/admin/siteguard-menu-login-history.php
@@ -60 +60 @@
+// FIX: strip CR/LF and sanitize before header( $name )
 setcookie( $name, $value, $expire, $path . '; samesite=' . $samesite, '', $secure, $httponly );
```

## Cross-verified false positives

### ⚫ XSS — `admin/siteguard-menu-login-alert.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/siteguard-menu-login-alert.php
+++ b/admin/siteguard-menu-login-alert.php
@@ -99 +99 @@
+			// FIX: esc_html( $opt_val_body )   /* or esc_attr / wp_kses_post depending on context */
 			<textarea name="<?php echo self::OPT_NAME_BODY; ?>" id="<?php echo self::OPT_NAME_BODY; ?>" cols="50" rows="5" ><?php echo esc_textarea( $opt_val_body ); ?></textarea>
```

### ⚫ XSS — `admin/siteguard-menu-login-history.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/siteguard-menu-login-history.php
+++ b/admin/siteguard-menu-login-history.php
@@ -40 +40 @@
+		// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ); ?>">
```

### ⚫ XSS — `admin/siteguard-menu-waf-tuning-support.php:348` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/siteguard-menu-waf-tuning-support.php
+++ b/admin/siteguard-menu-waf-tuning-support.php
@@ -348 +348 @@
+				// FIX: esc_html( $ids )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<p>' . esc_html( _n( 'You have specified this rule for deletion:', 'You have specified these rules for deletion:', count( $ids ), 'siteguard' ) ) . '</p>';
```

---

```
======================================
Round Summary

Target:          siteguard
Version:         1.8.7
Finding:         header_injection via setcookie
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 3
Root Cause:      setcookie( $name, $value, [
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
