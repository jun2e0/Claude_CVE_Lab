# Vulnerability Scan Report — `conditional-widgets` v3.3

- Generated: 2026-08-10 10:44:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `779e3de4af8b4e4a0e6988307f656c83e6ab9259cbe8a10dac8ec41a21bc2b91`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### ⚪ XSS — `form.php:106` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/form.php
+++ b/form.php
@@ -106 +106 @@
+								// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 								echo "<input type='checkbox' name='cw_custom[{$type}][{$tax}][all]' value='1' " . checked( $custom_subdata['all'], 1, 0 ) . " >";
```

### ⚪ XSS — `form.php:112` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/form.php
+++ b/form.php
@@ -112 +112 @@
+									// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 									echo "<input type='checkbox' name='cw_custom[{$type}][{$tax}][sub]' " . checked( $custom_subdata['sub'], 1, 0 ) . ">";
```

---

```
======================================
Round Summary

Target:          conditional-widgets
Version:         3.3
Finding:         xss via echo
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo "<input type='checkbox' name='cw_custom[{$type}][{$tax}][all]' value='1' " 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
