# Vulnerability Scan Report — `woocommerce-product-price-based-on-countries` v4.3.3

- Generated: 2026-08-03 05:26:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `08ec41e195a79234c79f7e993780bd4a868af98ffdf082c78df9de278d16d7f3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### ⚪ DESERIALIZE — `includes/class-wcpbc-pricing-zone.php:404` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-wcpbc-pricing-zone.php
+++ b/includes/class-wcpbc-pricing-zone.php
@@ -404 +404 @@
+					// FIX: json_decode($value[ $key ]) OR unserialize($value[ $key ], ['allowed_classes' => false])
 					$value[ $key ] = maybe_unserialize( $post_meta_value[0] );
```

## Cross-verified false positives

### ⚫ XSS — `includes/class-wcpbc-frontend.php:417` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wcpbc-frontend.php
+++ b/includes/class-wcpbc-frontend.php
@@ -417 +417 @@
+			// FIX: esc_html( $sPrice )   /* or esc_attr / wp_kses_post depending on context */
 			echo wp_kses_post( '<p class="demo_store">' . sprintf( __( '%1$sPrice Based Country%2$s test mode enabled for testing %3$s. You should do tests on private browsing mode. Browse in private with %4$sFirefox%7$s, %5$sChrome%7$s and %6$sSafari%7$s', 'woocommerce-product-price-based-on-countries' ), '<strong>', '</strong>', $country, '<a style="display:inline;float:none;text-decoration:underline;" target="_blank" href="https://support.mozilla.org/en-US/kb/private-browsing-use-firefox-without-history">', '<a style="display:inline;float:none;text-decoration:underline;" target="_blank" href="https://support.google.com/chrome/answer/95464?hl=en">', '<a style="display:inline;float:none;text-decoration:underline;" target="_blank" href="https://support.apple.com/kb/ph19216?locale=en_US">', '</a>' ) . '</p>' );
```

---

```
======================================
Round Summary

Target:          woocommerce-product-price-based-on-countries
Version:         4.3.3
Finding:         deserialize via maybe_unserialize
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      $value[ $key ] = maybe_unserialize( $post_meta_value[0] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
