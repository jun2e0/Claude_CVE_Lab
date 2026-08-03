# Vulnerability Scan Report — `pushpress` v0.1.10

- Generated: 2026-08-03 05:27:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bc799611d6280403ee198388c0c599dbd963a4b889e1dfb206ce9ee60e8c2736`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 3 |

## Findings (candidates / confirmed)

### ⚪ OPTIONS_WRITE — `class-pushpress.php:35` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class-pushpress.php
+++ b/class-pushpress.php
@@ -35 +35 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'pushpress_subscribers', $subs );
```

### ⚪ XSS — `class-pushpress.php:228` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class-pushpress.php
+++ b/class-pushpress.php
@@ -228 +228 @@
+		// FIX: esc_html( $msg )   /* or esc_attr / wp_kses_post depending on context */
 		echo $msg;
```

### ⚪ OPTIONS_WRITE — `class-pushpress.php:244` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class-pushpress.php
+++ b/class-pushpress.php
@@ -244 +244 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'pushpress_subscribers', $subs );
```

---

```
======================================
Round Summary

Target:          pushpress
Version:         0.1.10
Finding:         options_write via update_option
Status:          needs_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      update_option( 'pushpress_subscribers', $subs );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
