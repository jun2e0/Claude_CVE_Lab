# Vulnerability Scan Report — `replace-image` v1.1.11

- Generated: 2026-07-22 07:12:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0c45d54e832b66ccb3e55a87eab7ddb1023517597d7122dbe54a7c5b0042151d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `hm-replace-image.php:221` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hm_replace_image_rd_notice_hide`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax hm_replace_image_rd_notice_hide() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ PATH_TRAVERSAL — `hm-replace-image.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches copy, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/hm-replace-image.php
+++ b/hm-replace-image.php
@@ -99 +99 @@
+		// FIX: sanitize_file_name( basename( $wp_filesystem ) ) + base-dir containment check
 		if (WP_Filesystem() && $wp_filesystem->copy($newFile, $oldFile)) {
```

---

```
======================================
Round Summary

Target:          replace-image
Version:         1.1.11
Finding:         broken_access_control via authed-ajax:hm_replace_image_rd_notice_hide
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_hm_replace_image_rd_notice_hide -> hm_replace_image_rd_notice_hide()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
