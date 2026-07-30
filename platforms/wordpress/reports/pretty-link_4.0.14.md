# Vulnerability Scan Report — `pretty-link` v4.0.14

- Generated: 2026-07-30 08:19:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e0cf92735f8673840d70c587a53ebc5f147307c0dfc98b3ac9d4103a90c2f71f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 6 |

> Knowledge base has 4 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 LFI — `src/Rest/Controllers/LinksController.php:182` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/src/Rest/Controllers/LinksController.php
+++ b/src/Rest/Controllers/LinksController.php
@@ -182 +182 @@
+                // FIX: use an allowlist; validate_file($request) and restrict to a known base dir
                 (array) ($request->get_param('include') ?: [])
```

### 🟠 OPTIONS_WRITE — `src/Rest/Controllers/StripeController.php:175` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/Rest/Controllers/StripeController.php
+++ b/src/Rest/Controllers/StripeController.php
@@ -175 +175 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('prli_customer_portal_notice_dismissed', (bool) $body['customer_portal_notice_dismissed']);
```

### 🟢 OPTIONS_WRITE — `src/Onboarding/Wizard.php:369` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/Onboarding/Wizard.php
+++ b/src/Onboarding/Wizard.php
@@ -369 +369 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('prli_options', $options);
```

### 🟢 OPEN_REDIRECT — `src/Redirect/Engine.php:294` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/Redirect/Engine.php
+++ b/src/Redirect/Engine.php
@@ -294 +294 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $target, home_url() ) )
 wp_redirect($target, $status, 'Pretty Links');
```

### 🟢 OPEN_REDIRECT — `src/Redirect/Engine.php:304` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/src/Redirect/Engine.php
+++ b/src/Redirect/Engine.php
@@ -304 +304 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $target, home_url() ) )
 header('Location: ' . str_replace(["\r", "\n"], '', $target), true, 302);
```

### 🟢 HEADER_INJECTION — `src/Redirect/Engine.php:304` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/src/Redirect/Engine.php
+++ b/src/Redirect/Engine.php
@@ -304 +304 @@
+// FIX: strip CR/LF and sanitize before header( $target )
 header('Location: ' . str_replace(["\r", "\n"], '', $target), true, 302);
```

### 🟢 OPTIONS_WRITE — `src/Rest/Controllers/LicenseController.php:210` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/Rest/Controllers/LicenseController.php
+++ b/src/Rest/Controllers/LicenseController.php
@@ -210 +210 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option(LicenseManager::OPTION_EDGE_UPDATES, $edge);
```

### 🟢 OPTIONS_WRITE — `src/Stripe/ConnectAjax.php:83` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/Stripe/ConnectAjax.php
+++ b/src/Stripe/ConnectAjax.php
@@ -83 +83 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('prli_options', $options);
```

---

```
======================================
Round Summary

Target:          pretty-link
Version:         4.0.14
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      (array) ($request->get_param('include') ?: [])
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
