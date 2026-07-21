# Vulnerability Scan Report — `miniorange-otp-verification` v5.5.2

- Generated: 2026-07-20 15:48:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `24889ac11d04e17ca470eda51053c0b637c33aee3992748dfae2c0ad8f1b6f27`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `addons/otpspampreventer/handler/class-mootpspampreventeraddonhandler.php:153` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/addons/otpspampreventer/handler/class-mootpspampreventeraddonhandler.php
+++ b/addons/otpspampreventer/handler/class-mootpspampreventeraddonhandler.php
@@ -153 +153 @@
+			// FIX: use an allowlist; validate_file($_GET['addon']) and restrict to a known base dir
 			if ( ! isset( $_GET['addon'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended -- Reading GET parameter for checking the addon name, doesn't require nonce verification.
```

### 🟡 LFI — `handler/class-moactionhandlerhandler.php:569` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/handler/class-moactionhandlerhandler.php
+++ b/handler/class-moactionhandlerhandler.php
@@ -569 +569 @@
+// FIX: use an allowlist; validate_file($target) and restrict to a known base dir
 require $target;
```

### ⚪ LFI — `addons/otpspampreventer/controllers/main-controller.php:19` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/addons/otpspampreventer/controllers/main-controller.php
+++ b/addons/otpspampreventer/controllers/main-controller.php
@@ -19 +19 @@
+// FIX: use an allowlist; validate_file($_GET['addon']) and restrict to a known base dir
 if ( isset( $_GET['addon'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended -- Reading GET parameter from the URL for checking the addon name, doesn't require nonce verification.
```

### ⚪ LFI — `addons/otpspampreventer/controllers/main-controller.php:20` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/addons/otpspampreventer/controllers/main-controller.php
+++ b/addons/otpspampreventer/controllers/main-controller.php
@@ -20 +20 @@
+	// FIX: use an allowlist; validate_file($_GET['addon']) and restrict to a known base dir
 	switch ( $_GET['addon'] ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended -- Reading GET parameter from the URL for checking the addon name, doesn't require nonce verification.
```

### 🟣 BROKEN_ACCESS_CONTROL — `handler/forms/class-defaultwordpressregistrationform.php:71` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-admin-post:validation_goBack`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-admin-post entry 'validation_goBack' -> _handle_validation_goBack_action() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `addons/otpspampreventer/handler/class-mootpspampreventeraddonhandler.php:157` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/otpspampreventer/handler/class-mootpspampreventeraddonhandler.php
+++ b/addons/otpspampreventer/handler/class-mootpspampreventeraddonhandler.php
@@ -157 +157 @@
+			// FIX: use an allowlist; validate_file($addon) and restrict to a known base dir
 			$addon = sanitize_text_field( wp_unslash( $_GET['addon'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended -- Reading GET parameter for checking the addon name, doesn't require nonce verification.
```

---

```
======================================
Round Summary

Target:          miniorange-otp-verification
Version:         5.5.2
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      if ( ! isset( $_GET['addon'] ) ) { // phpcs:ignore WordPress.Security.NonceVerif
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
