# Vulnerability Scan Report — `transients-manager` v2.0.7

- Generated: 2026-08-03 05:26:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2b1fde7fa77234ff27d59b8ab9b51f1a6ca659a8da7e2eb7ca882c755a59c543`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `src/TransientsManager.php:430` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/TransientsManager.php
+++ b/src/TransientsManager.php
@@ -430 +430 @@
+                                    // FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
                                     echo $value; // HTML OK
```

### ⚪ DESERIALIZE — `src/TransientsManager.php:877` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/TransientsManager.php
+++ b/src/TransientsManager.php
@@ -877 +877 @@
+        // FIX: json_decode($value) OR unserialize($value, ['allowed_classes' => false])
         $value = maybe_unserialize( $transient->option_value );
```

## Cross-verified false positives

### ⚫ SQLI — `src/TransientsManager.php:1241` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/TransientsManager.php
+++ b/src/TransientsManager.php
@@ -1241 +1241 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
         $count        = $wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_id IN ({$format})", $transients_ids_filtered ) );
```

---

```
======================================
Round Summary

Target:          transients-manager
Version:         2.0.7
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      echo $value; // HTML OK
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
