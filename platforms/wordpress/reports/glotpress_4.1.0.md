# Vulnerability Scan Report — `glotpress` v4.1.0

- Generated: 2026-08-18 05:23:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d535105b5a3ef6c585bfafed3825634e1bbe1579cd42736bf1d74521470b26b5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ XSS — `gp-includes/routes/translation.php:174` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/gp-includes/routes/translation.php
+++ b/gp-includes/routes/translation.php
@@ -174 +174 @@
+			// FIX: esc_html( $format )   /* or esc_attr / wp_kses_post depending on context */
 			echo $format->print_exported_file( $project, $locale, $translation_set, $entries );
```

---

```
======================================
Round Summary

Target:          glotpress
Version:         4.1.0
Finding:         xss via echo
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo $format->print_exported_file( $project, $locale, $translation_set, $entries
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
