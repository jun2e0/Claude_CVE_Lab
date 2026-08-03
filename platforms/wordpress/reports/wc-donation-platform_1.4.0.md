# Vulnerability Scan Report — `wc-donation-platform` v1.4.0

- Generated: 2026-08-03 07:40:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c99d91703ef19744c1dbb26d902cee1bf005af7e1a5df2cdaddcb6de6276aa45`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/templates/wcdp_step_1_amount.php:59` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/templates/wcdp_step_1_amount.php
+++ b/includes/templates/wcdp_step_1_amount.php
@@ -59 +59 @@
+// FIX: esc_html( $wcdp_price_field )   /* or esc_attr / wp_kses_post depending on context */
 echo $wcdp_price_field
```

### 🟡 XSS — `includes/templates/wcdp_step_1_amount.php:130` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/templates/wcdp_step_1_amount.php
+++ b/includes/templates/wcdp_step_1_amount.php
@@ -130 +130 @@
+// FIX: esc_html( $wcdp_price_field )   /* or esc_attr / wp_kses_post depending on context */
 echo $wcdp_price_field;
```

## Cross-verified false positives

### ⚫ LFI — `includes/integrations/express-checkout/class-wcdp-express-checkout.php:124` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/integrations/express-checkout/class-wcdp-express-checkout.php
+++ b/includes/integrations/express-checkout/class-wcdp-express-checkout.php
@@ -124 +124 @@
+        // FIX: use an allowlist; validate_file($stream) and restrict to a known base dir
         $stream = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          wc-donation-platform
Version:         1.4.0
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      echo $wcdp_price_field
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
