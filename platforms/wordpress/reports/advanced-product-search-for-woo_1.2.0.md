# Vulnerability Scan Report — `advanced-product-search-for-woo` v1.2.0

- Generated: 2026-07-25 02:01:48Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `bbcd38630f76f5efd197f62baae00db9ac0d880486a5814b40a153bec4ce9939`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟢 RCE — `lib/predic-widget/class/fields/class-predic-widget-select-field.php:119` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $this)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/lib/predic-widget/class/fields/class-predic-widget-select-field.php
+++ b/lib/predic-widget/class/fields/class-predic-widget-select-field.php
@@ -119 +119 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $select_options ) + allowlist
 $select_options = call_user_func( $this->options['callable'] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/classes-search.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:apsw_get_woo_search_result`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler apsw_get_woo_search_result() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          advanced-product-search-for-woo
Version:         1.2.0
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $select_options = call_user_func( $this->options['callable'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
