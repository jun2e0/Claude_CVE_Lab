# Vulnerability Scan Report — `social-lite` v1.8.3

- Generated: 2026-07-26 14:09:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d52d9928fd4b555549744e6ea19d846861abb305aa34658eafd1d04c956f69be`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `inc/base/shortcodes/view/BioLinkShortcodesTemplate.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/base/shortcodes/view/BioLinkShortcodesTemplate.php
+++ b/inc/base/shortcodes/view/BioLinkShortcodesTemplate.php
@@ -11 +11 @@
+        // FIX: esc_html( $_GET['shortcode'] )   /* or esc_attr / wp_kses_post depending on context */
         <?php echo BioLinkShortcodes::instance()->executeShortcode(sanitize_text_field($_GET['shortcode']), is_home() || is_front_page() ? BioLinkData::instance()->getHomepageBioLink()['id'] : get_queried_object_id()); ?>
```

---

```
======================================
Round Summary

Target:          social-lite
Version:         1.8.3
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
