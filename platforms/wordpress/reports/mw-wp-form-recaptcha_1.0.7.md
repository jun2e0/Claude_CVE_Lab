# Vulnerability Scan Report — `mw-wp-form-recaptcha` v1.0.7

- Generated: 2026-09-14 04:06:19Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e92a3ec99830c9d432543f2739d222f4696882c2cf9d55ca85cb46ff2fb6d97f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `mw-wp-form-recaptcha.php:45` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/mw-wp-form-recaptcha.php
+++ b/mw-wp-form-recaptcha.php
@@ -45 +45 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <p><input type="checkbox" name="mw-wp-form-recaptcha-centering" <?php checked( get_option( 'mw-wp-form-recaptcha-centering' ), 1 ); ?> value="1"> <?php echo __( 'Centering reCAPTCHA', 'mw-wp-form-recaptcha' ); ?></p>
```

### 🔵 OPTIONS_WRITE — `mw-wp-form-recaptcha.php:64` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/mw-wp-form-recaptcha.php
+++ b/mw-wp-form-recaptcha.php
@@ -64 +64 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'mw-wp-form-recaptcha-sitekey', $_POST['mw-wp-form-recaptcha-sitekey'] );
```

### 🔵 OPTIONS_WRITE — `mw-wp-form-recaptcha.php:71` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/mw-wp-form-recaptcha.php
+++ b/mw-wp-form-recaptcha.php
@@ -71 +71 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'mw-wp-form-recaptcha-centering', $_POST['mw-wp-form-recaptcha-centering'] );
```

---

```
======================================
Round Summary

Target:          mw-wp-form-recaptcha
Version:         1.0.7
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      <p><input type="checkbox" name="mw-wp-form-recaptcha-centering" <?php checked( g
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
