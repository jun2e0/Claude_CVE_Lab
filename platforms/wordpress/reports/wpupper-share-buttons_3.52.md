# Vulnerability Scan Report — `wpupper-share-buttons` v3.52

- Generated: 2026-08-31 08:50:23Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `db2a18595d2be8d645b6555ed5e21c9746f04230da79be6f933b237f37c46e97`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `Vendor/list-table.php:597` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('vendor'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Vendor/list-table.php
+++ b/Vendor/list-table.php
@@ -597 +597 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf( "<option %s value='%s'>%s</option>\n",
```

---

```
======================================
Round Summary

Target:          wpupper-share-buttons
Version:         3.52
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
