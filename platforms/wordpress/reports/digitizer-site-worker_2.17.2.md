# Vulnerability Scan Report — `digitizer-site-worker` v2.17.2

- Generated: 2026-09-12 05:37:16Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e933479a1a67aa1af06bc92d49f098893c9cc9cf9c7dad3ff33aff520e00da72`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### ⚪ SQLI — `includes/class-aura-worker-rules.php:1446` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-aura-worker-rules.php
+++ b/includes/class-aura-worker-rules.php
@@ -1446 +1446 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $raw )   /* never interpolate raw */
 		$raw = $wpdb->get_var(
```

### ⚪ DESERIALIZE — `includes/class-aura-worker-rules.php:1468` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-aura-worker-rules.php
+++ b/includes/class-aura-worker-rules.php
@@ -1468 +1468 @@
+		// FIX: json_decode($stored) OR unserialize($stored, ['allowed_classes' => false])
 		$stored = maybe_unserialize( $raw );
```

### ⚪ DESERIALIZE — `includes/class-aura-worker-rules.php:1823` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-aura-worker-rules.php
+++ b/includes/class-aura-worker-rules.php
@@ -1823 +1823 @@
+		// FIX: json_decode($rec) OR unserialize($rec, ['allowed_classes' => false])
 		$rec = null === $raw ? null : maybe_unserialize( $raw );
```

### ⚪ DESERIALIZE — `includes/class-aura-worker-rules.php:1862` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-aura-worker-rules.php
+++ b/includes/class-aura-worker-rules.php
@@ -1862 +1862 @@
+		// FIX: json_decode($raw) OR unserialize($raw, ['allowed_classes' => false])
 		return null === $raw ? '' : (string) maybe_unserialize( $raw );
```

## Cross-verified false positives

### ⚫ SQLI — `includes/class-aura-worker-rules.php:1841` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-aura-worker-rules.php
+++ b/includes/class-aura-worker-rules.php
@@ -1841 +1841 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $raw )   /* never interpolate raw */
 		$raw = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s LIMIT 1", $name ) );
```

---

```
======================================
Round Summary

Target:          digitizer-site-worker
Version:         2.17.2
Finding:         sqli via wpdb->get_var
Status:          needs_review
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      $raw = $wpdb->get_var(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
