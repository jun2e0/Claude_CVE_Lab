# Vulnerability Scan Report — `openpay-cards` v3.0.4

- Generated: 2026-07-26 13:17:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2e643f2d3e9900dca0cd4368a4ce8233ad0f07f273b62808fcb52908146f621c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 OPEN_REDIRECT — `openpay_cards.php:112` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/openpay_cards.php
+++ b/openpay_cards.php
@@ -112 +112 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $openpay_cards, home_url() ) )
 wp_redirect($openpay_cards->get_return_url($order));
```

---

```
======================================
Round Summary

Target:          openpay-cards
Version:         3.0.4
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_redirect($openpay_cards->get_return_url($order));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
