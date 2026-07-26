# Vulnerability Scan Report — `mediamatic` v3.1

- Generated: 2026-07-26 12:35:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `540749cb19225e8d24335811113505626c7a5a674d814457e44111ab5548b26d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `includes/class-media-replacer.php:75` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $attachment_id/$file_data)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/class-media-replacer.php
+++ b/includes/class-media-replacer.php
@@ -75 +75 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $upload = wp_handle_upload($file_data, $overrides);
```

---

```
======================================
Round Summary

Target:          mediamatic
Version:         3.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
