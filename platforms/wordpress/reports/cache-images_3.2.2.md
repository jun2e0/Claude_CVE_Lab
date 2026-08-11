# Vulnerability Scan Report — `cache-images` v3.2.2

- Generated: 2026-08-11 01:01:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e663d832819a70de1edf66a589f10c0eb184962ce449cbbdd34941e1e24d6da1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ SQLI — `cache-images.php:355` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cache-images.php
+++ b/cache-images.php
@@ -355 +355 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $postid_list )   /* never interpolate raw */
 		$postid_list = $wpdb->get_results( $wpdb->prepare( "SELECT DISTINCT ID FROM $wpdb->posts WHERE post_content LIKE ('%<img%') AND post_content LIKE ('%s')", '%' . $wpdb->esc_like( $domain ) . '%' ) );
```

### ⚫ SQLI — `cache-images.php:374` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cache-images.php
+++ b/cache-images.php
@@ -374 +374 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $postid_list )   /* never interpolate raw */
 		$postid_list = $wpdb->get_results( $wpdb->prepare( "SELECT DISTINCT ID FROM $wpdb->posts WHERE post_content LIKE ('%s')", '%' . $wpdb->esc_like( $domain ) . '%' ));
```

---

```
======================================
Round Summary

Target:          cache-images
Version:         3.2.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
