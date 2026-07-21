# Vulnerability Scan Report — `wordpress-importer` v0.9.5

- Generated: 2026-07-17 02:30:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0d60e58269d8dadf938442e073456d7d1f0cd02ac5c75bd77409ed67b79ad699`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `class-wp-import.php:455` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/class-wp-import.php
+++ b/class-wp-import.php
@@ -455 +455 @@
+						// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 						echo ' ' . $user_id->get_error_message();
```

---

```
======================================
Round Summary

Target:          wordpress-importer
Version:         0.9.5
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo ' ' . $user_id->get_error_message();
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
