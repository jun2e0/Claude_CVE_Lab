# Vulnerability Scan Report — `cities-shipping-zones-for-woocommerce` v1.3.2

- Generated: 2026-08-11 05:54:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d80e2f677b9845c8af8ca067b305a20dbe9fee2e4fbcac24831d23147e5f3f9d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `cities-shipping-zones-for-woocommerce.php:477` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/cities-shipping-zones-for-woocommerce.php
+++ b/cities-shipping-zones-for-woocommerce.php
@@ -477 +477 @@
+					// FIX: use an allowlist; validate_file($_POST['wc_csz_set_zone_country']) and restrict to a known base dir
 					include( 'i18n/cities/' . $_POST['wc_csz_set_zone_country'] . '.php' );
```

## Cross-verified false positives

### ⚫ XSS — `cities-shipping-zones-for-woocommerce.php:1357` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cities-shipping-zones-for-woocommerce.php
+++ b/cities-shipping-zones-for-woocommerce.php
@@ -1357 +1357 @@
+					// FIX: esc_html( $country )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<table><h3>' . esc_html__( 'Country / Region', 'woocommerce' ) . ': ' . WC()->countries->countries[ $country ] . '</h3>';
```

---

```
======================================
Round Summary

Target:          cities-shipping-zones-for-woocommerce
Version:         1.3.2
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      include( 'i18n/cities/' . $_POST['wc_csz_set_zone_country'] . '.php' );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
