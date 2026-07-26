# Vulnerability Scan Report — `wp-document-revisions` v5.1.3

- Generated: 2026-07-26 03:26:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `989e2472335161f3b09fc0f453e7c4eac3964a49bcee4dbaef874ae4e3a8443b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/trait-wp-document-revisions-file-handler.php:412` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/trait-wp-document-revisions-file-handler.php
+++ b/includes/trait-wp-document-revisions-file-handler.php
@@ -412 +412 @@
+// FIX: esc_html( $ctx )   /* or esc_attr / wp_kses_post depending on context */
 echo deflate_add( $ctx, $chunk, ZLIB_NO_FLUSH );
```

---

```
======================================
Round Summary

Target:          wp-document-revisions
Version:         5.1.3
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo deflate_add( $ctx, $chunk, ZLIB_NO_FLUSH );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
