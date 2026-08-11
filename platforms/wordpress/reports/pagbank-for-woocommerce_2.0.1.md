# Vulnerability Scan Report — `pagbank-for-woocommerce` v2.0.1

- Generated: 2026-08-11 09:00:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `26b2d2eedce4e02c30e604fbc4fe12b3900d4d7f981a65ad6a3d8f46bbf03f18`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `src/core/Presentation/SettingsApi.php:144` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/src/core/Presentation/SettingsApi.php
+++ b/src/core/Presentation/SettingsApi.php
@@ -144 +144 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 delete_option( $option_key );
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/core/Presentation/WebhookHandler.php:39` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:pagbank_woocommerce_handler`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler handle() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `src/core/Presentation/WebhookHandler.php:224` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/core/Presentation/WebhookHandler.php
+++ b/src/core/Presentation/WebhookHandler.php
@@ -224 +224 @@
+			// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 			$input   = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          pagbank-for-woocommerce
Version:         2.0.1
Finding:         options_write via delete_option
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      delete_option( $option_key );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
