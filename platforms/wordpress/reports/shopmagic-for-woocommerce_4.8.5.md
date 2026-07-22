# Vulnerability Scan Report — `shopmagic-for-woocommerce` v4.8.5

- Generated: 2026-07-22 10:05:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0b1f164b830c5e7a312a0e617cf04544116c0d723ef245ca85c3b354b1303e03`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `src/Components/Routing/WpRoutesRegistry.php:139` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/Components/Routing/WpRoutesRegistry.php
+++ b/src/Components/Routing/WpRoutesRegistry.php
@@ -139 +139 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo $response->get_data(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟢 HEADER_INJECTION — `src/Api/Controller/MarketingListsController.php:116` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/src/Api/Controller/MarketingListsController.php
+++ b/src/Api/Controller/MarketingListsController.php
@@ -116 +116 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header(
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Welcome/Popups.php:93` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:shopmagic_notice_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax shopmagic_get_started_notice_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          shopmagic-for-woocommerce
Version:         4.8.5
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      echo $response->get_data(); // phpcs:ignore WordPress.Security.EscapeOutput.Outp
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
