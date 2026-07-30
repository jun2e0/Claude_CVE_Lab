# Vulnerability Scan Report — `fluentform` v6.2.9

- Generated: 2026-07-30 01:26:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6d95c01dfc555b55c174b013d20e7557fd6e1a51184c7a6c9cdf48a89ce419ce`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 2 |

> Knowledge base has 4 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 LFI — `app/Services/Spout/Common/Helper/GlobalFunctionsHelper.php:168` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $filePath)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/Services/Spout/Common/Helper/GlobalFunctionsHelper.php
+++ b/app/Services/Spout/Common/Helper/GlobalFunctionsHelper.php
@@ -168 +168 @@
+// FIX: use an allowlist; validate_file($realFilePath) and restrict to a known base dir
 return file_get_contents($realFilePath);
```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Modules/Payments/Classes/PaymentEntries.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:fluentform-do_entry_bulk_actions_payment`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax handleBulkAction() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `app/Modules/Payments/PaymentMethods/Stripe/API/StripeListener.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/Modules/Payments/PaymentMethods/Stripe/API/StripeListener.php
+++ b/app/Modules/Payments/PaymentMethods/Stripe/API/StripeListener.php
@@ -27 +27 @@
+        // FIX: use an allowlist; validate_file($body) and restrict to a known base dir
         $body = @file_get_contents('php://input');
```

### ⚫ XSS — `app/Views/admin/form/form_wrapper.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Views/admin/form/form_wrapper.php
+++ b/app/Views/admin/form/form_wrapper.php
@@ -29 +29 @@
+                    // FIX: esc_html( $_SERVER['HTTP_REFERER'] )   /* or esc_attr / wp_kses_post depending on context */
                     <a class="ff_menu_link" href="<?php echo esc_url(sanitize_url($_SERVER['HTTP_REFERER'])) ;?>">
```

---

```
======================================
Round Summary

Target:          fluentform
Version:         6.2.9
Finding:         lfi via file_get_contents
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      return file_get_contents($realFilePath);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
