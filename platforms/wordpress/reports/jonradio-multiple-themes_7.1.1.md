# Vulnerability Scan Report — `jonradio-multiple-themes` v7.1.1

- Generated: 2026-08-03 02:40:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9fefb8a2398bb15fccfeb49cb0421cda615fb6dd330c53c3e7ee2cc31a530ea9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ XSS — `includes/admin.php:1025` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin.php
+++ b/includes/admin.php
@@ -1025 +1025 @@
+	// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 	echo '<li>Web Server software is ' . getenv( 'SERVER_SOFTWARE' ) . '</li>';
```

---

```
======================================
Round Summary

Target:          jonradio-multiple-themes
Version:         7.1.1
Finding:         xss via echo
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo '<li>Web Server software is ' . getenv( 'SERVER_SOFTWARE' ) . '</li>';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
