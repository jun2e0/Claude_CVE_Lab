# Vulnerability Scan Report — `multiple-featured-images` v0.5.0

- Generated: 2026-08-04 01:07:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7b46032cdcf7c07084aee1e0087dfe9d996cdb4e065a356cef766d1e0d18260c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `Model/Image_Box.php:160` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Model/Image_Box.php
+++ b/Model/Image_Box.php
@@ -160 +160 @@
+        // FIX: esc_html( $label_set )   /* or esc_attr / wp_kses_post depending on context */
         echo $label_set;
```

### ⚪ XSS — `Model/Image_Box.php:119` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/Model/Image_Box.php
+++ b/Model/Image_Box.php
@@ -119 +119 @@
-        <p class="hide-if-no-js hide-if-no-image-<?php echo $id; ?>" style="<?php echo $hide_remove_button; ?>"><a href="#" class="kdmfi-media-delete kdmfi-media-delete-<?php echo $id; ?>" data-title="<?php echo $title; ?>" data-button="<?php echo $label_use; ?>" data-id="<?php echo $id; ?>" data-nonce="<?php echo $nonce; ?>" data-postid="<?php echo $post->ID; ?>" data-label_set="<?php echo $label_set; ?>"><?php echo $label_remove; ?></a></p>    
+        // FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
+        <p class="hide-if-no-js hide-if-no-image-<?php echo $id; ?>" style="<?php echo $hide_remove_button; ?>"><a href="#" class="kdmfi-media-delete kdmfi-media-delete-<?php echo $id; ?>" data-title="<?php echo $title; ?>" data-button="<?php echo $label_use; ?>" data-id="<?php echo $id; ?>" data-nonce="<?php echo $nonce; ?>" data-postid="<?php echo $post->ID; ?>" data-label_set="<?php echo $label_set; ?>"><?php echo $label_remove; ?></a></p>
```

---

```
======================================
Round Summary

Target:          multiple-featured-images
Version:         0.5.0
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo $label_set;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
