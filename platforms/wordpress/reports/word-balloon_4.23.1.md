# Vulnerability Scan Report — `word-balloon` v4.23.1

- Generated: 2026-07-28 05:16:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1f9034dae8aa8ee9f9294fbfeb19c42f6060b06386c49a503eaa6e921216f88a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:word_balloon_nonce_action_center`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax word_balloon_nonce_action_event() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `inc/admin.php:557` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin.php
+++ b/inc/admin.php
@@ -557 +557 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( array(
```

### ⚫ XSS — `inc/ajax_nonce.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/ajax_nonce.php
+++ b/inc/ajax_nonce.php
@@ -42 +42 @@
+// FIX: esc_html( $w_b_json )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $w_b_json );
```

### ⚫ XSS — `inc/ajax_nonce.php:109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/ajax_nonce.php
+++ b/inc/ajax_nonce.php
@@ -109 +109 @@
+// FIX: esc_html( $w_b_json )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $w_b_json );
```

---

```
======================================
Round Summary

Target:          word-balloon
Version:         4.23.1
Finding:         broken_access_control via authed-ajax:word_balloon_nonce_action_center
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      wp_ajax_word_balloon_nonce_action_center -> word_balloon_nonce_action_event()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
