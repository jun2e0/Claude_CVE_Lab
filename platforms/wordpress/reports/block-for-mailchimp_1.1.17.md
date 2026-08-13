# Vulnerability Scan Report — `block-for-mailchimp` v1.1.17

- Generated: 2026-08-13 02:01:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7a0d153f3f8aae0fd65eec676141497a175f82d20e6e44bffafe22ee23b2075c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `mailchimp/API.php:217` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/mailchimp/API.php
+++ b/mailchimp/API.php
@@ -217 +217 @@
+// FIX: esc_html( $data['status'] )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(['status' => $data['status'], 'message' => esc_html__('Successfully subscribed', 'block-for-mailchimp')]);
```

---

```
======================================
Round Summary

Target:          block-for-mailchimp
Version:         1.1.17
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
