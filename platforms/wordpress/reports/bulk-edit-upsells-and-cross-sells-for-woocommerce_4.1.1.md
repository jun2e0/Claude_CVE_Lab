# Vulnerability Scan Report — `bulk-edit-upsells-and-cross-sells-for-woocommerce` v4.1.1

- Generated: 2026-07-18 03:44:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bd5c1096d3554869bee60dd6a0e3fa92d3e14bb81a5429a19c53d30985ac2773`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/beucw-settings.php:2972` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/beucw-settings.php
+++ b/includes/beucw-settings.php
@@ -2972 +2972 @@
+// FIX: esc_html( $build_prompt['prompt_token'] )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $build_prompt['prompt_token'] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/beucw-settings.php:917` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:beucw_update_new_sale_notice_read`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax beucw_update_new_sale_notice_read() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          bulk-edit-upsells-and-cross-sells-for-woocommerce
Version:         4.1.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo wp_json_encode( $build_prompt['prompt_token'] );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
