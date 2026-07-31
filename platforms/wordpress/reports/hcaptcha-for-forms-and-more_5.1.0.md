# Vulnerability Scan Report — `hcaptcha-for-forms-and-more` v5.1.0

- Generated: 2026-07-31 04:04:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `11e62b2284772d16ccd88a6315ac2280daaf2c20d4e96b580f65ef5ff16f3636`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `src/php/Settings/General.php:1058` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/php/Settings/General.php
+++ b/src/php/Settings/General.php
@@ -1058 +1058 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $this->update_option( 'license', $license );
```

### ⚪ OPTIONS_WRITE — `src/php/Settings/AntiSpamPage.php:578` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/php/Settings/AntiSpamPage.php
+++ b/src/php/Settings/AntiSpamPage.php
@@ -578 +578 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_site_option( $this->option_name(), $settings );
```

### ⚪ OPTIONS_WRITE — `src/php/Settings/AntiSpamPage.php:583` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/php/Settings/AntiSpamPage.php
+++ b/src/php/Settings/AntiSpamPage.php
@@ -583 +583 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( $this->option_name(), $settings );
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/php/Spectra/Form.php:57` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:uagb_process_forms`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler process_ajax() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `src/php/WooCommercePayPalPayments/Button.php:177` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/php/WooCommercePayPalPayments/Button.php
+++ b/src/php/WooCommercePayPalPayments/Button.php
@@ -177 +177 @@
+		// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 		$input = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          hcaptcha-for-forms-and-more
Version:         5.1.0
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      $this->update_option( 'license', $license );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
