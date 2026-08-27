# Vulnerability Scan Report — `exmage-wp-image-links` v1.1.4

- Generated: 2026-08-27 01:14:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b4db7f72341fcd0245b90854ee4e36c4f7f09e5d91afa885baecf1745ef54ecb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `exmage-wp-image-links.php:219` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler admin_init is [ANY-LOGGED-IN? | HIGH] with guard=exmage_stop_processing and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `exmage-wp-image-links.php:656` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/exmage-wp-image-links.php
+++ b/exmage-wp-image-links.php
@@ -656 +656 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $file = wp_handle_sideload($file_array, array('test_form' => false));
```

---

```
======================================
Round Summary

Target:          exmage-wp-image-links
Version:         1.1.4
Finding:         broken_access_control via fixed option / meta write
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      set_transient( 'villatheme_call', $this->data['slug'], DAY_IN_SECONDS );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
