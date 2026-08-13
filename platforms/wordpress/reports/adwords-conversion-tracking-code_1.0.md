# Vulnerability Scan Report — `adwords-conversion-tracking-code` v1.0

- Generated: 2026-08-13 06:20:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1e33aaa28da46c953531bd1b903be7b8075511f7527e28eccb9cc68ea05624a3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `adwords-conversion-tracking-code.php:103` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adwords-conversion-tracking-code.php
+++ b/adwords-conversion-tracking-code.php
@@ -103 +103 @@
+// FIX: esc_html( $tlpAdwordCode )   /* or esc_attr / wp_kses_post depending on context */
 <textarea name="actc_adword_code" cols="60" rows="8"><?php echo stripslashes((@$tlpAdwordCode ? @$tlpAdwordCode : null)); ?></textarea>
```

### 🟢 XSS — `adwords-conversion-tracking-code.php:131` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/adwords-conversion-tracking-code.php
+++ b/adwords-conversion-tracking-code.php
@@ -131 +131 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html;
```

### 🔵 OPTIONS_WRITE — `adwords-conversion-tracking-code.php:78` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/adwords-conversion-tracking-code.php
+++ b/adwords-conversion-tracking-code.php
@@ -78 +78 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'actc_adword_code', $_POST['actc_adword_code'] );
```

---

```
======================================
Round Summary

Target:          adwords-conversion-tracking-code
Version:         1.0
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      <textarea name="actc_adword_code" cols="60" rows="8"><?php echo stripslashes((@$
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
