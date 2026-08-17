# Vulnerability Scan Report — `woo-conditional-payment-gateways` v1.16.5

- Generated: 2026-08-17 06:25:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ade75ded0dc519b9d557c39c212505770659ee128c17895246bd8177f8fa6871`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `modules/core/views/backend/conditions-metaboxes-html.php:177` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/core/views/backend/conditions-metaboxes-html.php
+++ b/modules/core/views/backend/conditions-metaboxes-html.php
@@ -177 +177 @@
+// FIX: esc_html( $is_disabled )   /* or esc_attr / wp_kses_post depending on context */
 <option value="" <?php selected(empty($is_disabled)); ?>><?php echo __("Enable the payment method(s)", WP_CPG_TEXT_DOMAIN); ?></option>
```

### 🔶 XSS — `modules/core/views/backend/conditions-metaboxes-html.php:184` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=wccpg_payment_gateways)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `modules/core/backend/conditions-metaboxes.php:39` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=wccpg_or_groups, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `modules/core/backend/conditions-metaboxes.php:53` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=wccpg_is_payment_gateway_disabled, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woo-conditional-payment-gateways
Version:         1.16.5
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      <option value="" <?php selected(empty($is_disabled)); ?>><?php echo __("Enable t
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
