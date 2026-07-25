# Vulnerability Scan Report — `flexible-subscriptions` v1.7.19

- Generated: 2026-07-25 15:36:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9a29400ae20a5c69c4a5a753e96aa17bd618689c4864fb47c4c302d28ec990e4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `vendor_prefixed/symfony/translation/Resources/bin/translation-status.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('vendor_prefixed'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/vendor_prefixed/symfony/translation/Resources/bin/translation-status.php
+++ b/vendor_prefixed/symfony/translation/Resources/bin/translation-status.php
@@ -52 +52 @@
+// FIX: esc_html( $argv[0] )   /* or esc_attr / wp_kses_post depending on context */
 echo \str_replace('translation-status.php', $argv[0], $usageInstructions);
```

---

```
======================================
Round Summary

Target:          flexible-subscriptions
Version:         1.7.19
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
