# Vulnerability Scan Report — `wp-content-copy-protector` v3.7

- Generated: 2026-07-17 08:43:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `81f3c868559cf3bea4483c14a154b0d6cb5a7fb50a2f85dede822273e7007b0a`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |

## Findings (candidates / confirmed)

### 🟡 XSS — `notifications.php:144` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/notifications.php
+++ b/notifications.php
@@ -144 +144 @@
+// FIX: esc_html( $dismiss_url )   /* or esc_attr / wp_kses_post depending on context */
 <li><a href="<?php echo $dismiss_url ?>"><span class="dashicons dashicons-smiley"></span><?php _e( 'I\'ve already left a review', 'wp-content-copy-protector' ) ?></a></li>
```

### 🟡 XSS — `notifications.php:145` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/notifications.php
+++ b/notifications.php
@@ -145 +145 @@
+// FIX: esc_html( $later_url )   /* or esc_attr / wp_kses_post depending on context */
 <li><a href="<?php echo $later_url ?>"><span class="dashicons dashicons-calendar-alt"></span><?php _e( 'Will Rate Later', 'wp-content-copy-protector' ) ?></a></li>
```

### 🟡 XSS — `notifications.php:146` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/notifications.php
+++ b/notifications.php
@@ -146 +146 @@
+// FIX: esc_html( $dismiss_url )   /* or esc_attr / wp_kses_post depending on context */
 <li><a href="<?php echo $dismiss_url ?>"><span class="dashicons dashicons-dismiss"></span><?php _e( 'Hide Forever', 'wp-content-copy-protector' ) ?></a></li></ul>
```

---

```
======================================
Round Summary

Target:          wp-content-copy-protector
Version:         3.7
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      <li><a href="<?php echo $dismiss_url ?>"><span class="dashicons dashicons-smiley
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
