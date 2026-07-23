# Vulnerability Scan Report — `metform` v4.1.8

- Generated: 2026-07-23 00:39:53Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `80c1d411156743fdde61229f5827306ac9510c41e23fbca20bb7549cf6c4c3a6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ XSS — `core/integrations/onboard/views/settings-sections/widgets.php:13` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/integrations/onboard/views/settings-sections/widgets.php
+++ b/core/integrations/onboard/views/settings-sections/widgets.php
@@ -13 +13 @@
+// FIX: esc_html( $_GET['met-onboard-steps'] )   /* or esc_attr / wp_kses_post depending on context */
 <div class="mf-admin-fields-container <?php echo isset($_GET['met-onboard-steps']) && $_GET['met-onboard-steps'] == 'loaded' ? 'mf-admin-widgets-container' : 'mf-admin-widget-list';  ?>">
```

---

```
======================================
Round Summary

Target:          metform
Version:         4.1.8
Finding:         xss via echo
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <div class="mf-admin-fields-container <?php echo isset($_GET['met-onboard-steps'
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
