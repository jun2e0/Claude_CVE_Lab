# Vulnerability Scan Report — `notifier` v3.0.4

- Generated: 2026-07-26 08:21:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c24af1c9f02bec2b327621d289a028f64c250b6c732fdbae3b4e9c933fd15428`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `includes/classes/integrations/class-notifier-woocommerce.php:1411` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/integrations/class-notifier-woocommerce.php
+++ b/includes/classes/integrations/class-notifier-woocommerce.php
@@ -1411 +1411 @@
+// FIX: json_decode($cart_contents) OR unserialize($cart_contents, ['allowed_classes' => false])
 $cart_contents = maybe_unserialize($cart_entry['cart_data']);
```

---

```
======================================
Round Summary

Target:          notifier
Version:         3.0.4
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $cart_contents = maybe_unserialize($cart_entry['cart_data']);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
