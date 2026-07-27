# Vulnerability Scan Report — `sociality` v1.3.6

- Generated: 2026-07-27 11:13:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c7397c9800637ce4b0284061ec7c501e6d8f989aab3a521d494c9e36a0da9bc8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### ⚪ XSS — `classes/class-likes.php:87` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/class-likes.php
+++ b/classes/class-likes.php
@@ -87 +87 @@
+            // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
             echo $this->get_likes( $post_id, $post_type );
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class-likes.php:49` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sociality-like-action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_post_like_action() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `classes/class-sharing.php:89` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-sharing.php
+++ b/classes/class-sharing.php
@@ -89 +89 @@
+                // FIX: esc_html( $share_url )   /* or esc_attr / wp_kses_post depending on context */
                 <body data-share-url="<?php echo esc_url( $share_url ); ?>">
```

---

```
======================================
Round Summary

Target:          sociality
Version:         1.3.6
Finding:         xss via echo
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      echo $this->get_likes( $post_id, $post_type );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
