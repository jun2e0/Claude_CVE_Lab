# Vulnerability Scan Report — `honeypot` v2.4.02

- Generated: 2026-07-23 02:22:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ad7b750826434ee5b8cab949b88b9e0166119cb011c6a71b6bf597dd49d7aebd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### ⚪ XSS — `includes/views/wpa_main.php:36` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/views/wpa_main.php
+++ b/includes/views/wpa_main.php
@@ -36 +36 @@
+            // FIX: esc_html( $tabKey )   /* or esc_attr / wp_kses_post depending on context */
             <a href="<?php echo admin_url(); ?>admin.php?page=wp-armour&tab=<?php echo $tabKey; ?>" class="nav-tab <?php echo $currentTab == $tabKey?'nav-tab-active':''; ?>"><?php echo $tabData['name']; ?></a>
```

### ⚪ LFI — `includes/views/wpa_main.php:44` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/views/wpa_main.php
+++ b/includes/views/wpa_main.php
@@ -44 +44 @@
+                // FIX: use an allowlist; validate_file($wpa_tabs[$currentTab]) and restrict to a known base dir
                 <?php include($wpa_tabs[$currentTab]['path']); ?>
```

---

```
======================================
Round Summary

Target:          honeypot
Version:         2.4.02
Finding:         xss via echo
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <a href="<?php echo admin_url(); ?>admin.php?page=wp-armour&tab=<?php echo $tabK
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
