# Vulnerability Scan Report — `checkfront-wp-booking` v3.7

- Generated: 2026-08-14 04:57:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7a0bce3692defc37618c7dda3adbf06a38e82a79bc7909a3bfcda5e4e777888f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `setup.php:90` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/setup.php
+++ b/setup.php
@@ -90 +90 @@
+// FIX: esc_html( $Checkfront )   /* or esc_attr / wp_kses_post depending on context */
 <a class="button-primary" href="https://<?php echo trim($Checkfront->host) ?>/manage/extend/integrate/droplet/?src=wordpress" value=" Update " target="_blank" id="shortcode_generator" />Launch Shortcode Generator</a>
```

---

```
======================================
Round Summary

Target:          checkfront-wp-booking
Version:         3.7
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <a class="button-primary" href="https://<?php echo trim($Checkfront->host) ?>/ma
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
