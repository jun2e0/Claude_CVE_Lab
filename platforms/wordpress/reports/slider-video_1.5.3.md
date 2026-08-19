# Vulnerability Scan Report — `slider-video` v1.5.3

- Generated: 2026-08-19 13:55:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `198e5c6c080695c0ff2d7d5b7127f78111981062f7f0565da3568fabdf8d7596`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `Rich-Web-Video-Slider-Ajax.php:101` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Rich-Web-Video-Slider-Ajax.php
+++ b/Rich-Web-Video-Slider-Ajax.php
@@ -101 +101 @@
+// FIX: json_decode($Rich_Web_VSlider_Image_Real) OR unserialize($Rich_Web_VSlider_Image_Real, ['allowed_classes' => false])
 $Rich_Web_VSlider_Image_Real=unserialize(wp_remote_get( "http://vimeo.com/api/v2/video/$Rich_Web_VSlider_Image[1].php" ));
```

## Cross-verified false positives

### ⚫ SSRF — `Rich-Web-Video-Slider-Ajax.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Rich-Web-Video-Slider-Ajax.php
+++ b/Rich-Web-Video-Slider-Ajax.php
@@ -101 +101 @@
+// FIX: wp_http_validate_url( $Rich_Web_VSlider_Image_Real ) + host allowlist before the request
 $Rich_Web_VSlider_Image_Real=unserialize(wp_remote_get( "http://vimeo.com/api/v2/video/$Rich_Web_VSlider_Image[1].php" ));
```

---

```
======================================
Round Summary

Target:          slider-video
Version:         1.5.3
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      $Rich_Web_VSlider_Image_Real=unserialize(wp_remote_get( "http://vimeo.com/api/v2
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
