# Vulnerability Scan Report — `cookie-law-info` v3.5.3

- Generated: 2026-07-17 02:41:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `10c9314bbdf52a3cb405e35db940cc0f30a26936419820679d854bb2955d848a`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### ⚪ XSS — `legacy/admin/modules/cookies/cookies.php:684` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/legacy/admin/modules/cookies/cookies.php
+++ b/legacy/admin/modules/cookies/cookies.php
@@ -684 +684 @@
+					// FIX: esc_html( $head_scripts )   /* or esc_attr / wp_kses_post depending on context */
 					echo wp_unslash( $head_scripts ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `legacy/admin/modules/cookies/cookies.php:696` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/legacy/admin/modules/cookies/cookies.php
+++ b/legacy/admin/modules/cookies/cookies.php
@@ -696 +696 @@
+					// FIX: esc_html( $body_scripts )   /* or esc_attr / wp_kses_post depending on context */
 					echo wp_unslash( $body_scripts ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

---

```
======================================
Round Summary

Target:          cookie-law-info
Version:         3.5.3
Finding:         xss via echo
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo wp_unslash( $head_scripts ); // phpcs:ignore WordPress.Security.EscapeOutpu
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
