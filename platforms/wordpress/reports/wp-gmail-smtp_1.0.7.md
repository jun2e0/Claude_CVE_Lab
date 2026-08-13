# Vulnerability Scan Report — `wp-gmail-smtp` v1.0.7

- Generated: 2026-08-13 22:26:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `50cc8ec6460378769ad25b10c47ff818b3b3acb161f7785c0f7077733ef7b387`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ XSS — `wp-gmail-smtp.php:239` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-gmail-smtp.php
+++ b/wp-gmail-smtp.php
@@ -239 +239 @@
+			// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<a class='nav-tab$class' href='?page=gmailsmtp&tab=$tab'>$name</a>";
```

---

```
======================================
Round Summary

Target:          wp-gmail-smtp
Version:         1.0.7
Finding:         xss via echo
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo "<a class='nav-tab$class' href='?page=gmailsmtp&tab=$tab'>$name</a>";
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
