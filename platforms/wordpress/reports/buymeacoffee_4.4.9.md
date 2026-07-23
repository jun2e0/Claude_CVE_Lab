# Vulnerability Scan Report — `buymeacoffee` v4.4.9

- Generated: 2026-07-23 05:11:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2b0a6f6a14d27f432b3a7220d203ee05056db56a33d4b0a225a5b9a171300ade`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### ⚪ XSS — `admin/partials/buy-me-a-coffee-admin-display.php:283` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/buy-me-a-coffee-admin-display.php
+++ b/admin/partials/buy-me-a-coffee-admin-display.php
@@ -283 +283 @@
+                // FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input id="popup-status" type="hidden" name="" value="<?php if (isset($_GET['status']) && $_GET['status'] == 'true') : echo 'true';
```

## Cross-verified false positives

### ⚫ XSS — `admin/partials/buy-me-a-coffee-admin-display.php:124` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/buy-me-a-coffee-admin-display.php
+++ b/admin/partials/buy-me-a-coffee-admin-display.php
@@ -124 +124 @@
+                        // FIX: esc_html( $_SERVER['HTTPS'] )   /* or esc_attr / wp_kses_post depending on context */
                         <a class="bmc-button bmc-button-primary" href="<?php echo URL . 'wp-auth?referer=' . urlencode((isset($_SERVER['HTTPS']) ? "https://" : "http://") . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI']) ?>">Connect </a>
```

---

```
======================================
Round Summary

Target:          buymeacoffee
Version:         4.4.9
Finding:         xss via echo
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      <input id="popup-status" type="hidden" name="" value="<?php if (isset($_GET['sta
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
