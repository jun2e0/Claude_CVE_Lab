# Vulnerability Scan Report — `update-urls` v1.4.7

- Generated: 2026-07-24 06:46:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `062ffa09e32914e1001e9a77b62590376709892206ac858d7bd7515059956689`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### ⚪ XSS — `lite/includes/Admin/Templates/tools.php:19` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/tools.php
+++ b/lite/includes/Admin/Templates/tools.php
@@ -19 +19 @@
+		   // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 		   class="nav-tab <?php echo 'backup-import' === $tab ? 'nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `lite/includes/Admin/Templates/tools.php:23` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lite/includes/Admin/Templates/tools.php
+++ b/lite/includes/Admin/Templates/tools.php
@@ -23 +23 @@
+		   // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 		   class="nav-tab <?php echo 'system-info' === $tab ? 'nav-tab-active' : ''; ?>">
```

---

```
======================================
Round Summary

Target:          update-urls
Version:         1.4.7
Finding:         xss via echo
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      class="nav-tab <?php echo 'backup-import' === $tab ? 'nav-tab-active' : ''; ?>">
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
