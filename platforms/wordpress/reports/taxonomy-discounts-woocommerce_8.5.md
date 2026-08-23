# Vulnerability Scan Report — `taxonomy-discounts-woocommerce` v8.5

- Generated: 2026-08-23 04:00:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `46257d1c57761e0324e387bbe9f2ea2cdb9aafc578fdd115e8885ffd06eb4b45`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟠 DESERIALIZE — `includes/class-wc-taxonomy-discounts-webdados.php:2824` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, semgrep) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-taxonomy-discounts-webdados.php
+++ b/includes/class-wc-taxonomy-discounts-webdados.php
@@ -2824 +2824 @@
+					// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 					$data    = maybe_unserialize( $meta->meta_value );
```

### 🟡 DESERIALIZE — `includes/class-wc-taxonomy-discounts-webdados.php:2731` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-taxonomy-discounts-webdados.php
+++ b/includes/class-wc-taxonomy-discounts-webdados.php
@@ -2731 +2731 @@
+// FIX: json_decode($old_data) OR unserialize($old_data, ['allowed_classes' => false])
 $old_data = maybe_unserialize( $results->meta_value );
```

---

```
======================================
Round Summary

Target:          taxonomy-discounts-woocommerce
Version:         8.5
Finding:         deserialize via maybe_unserialize
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $data    = maybe_unserialize( $meta->meta_value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
