# Vulnerability Scan Report — `seowriting` v1.12.5

- Generated: 2026-08-10 11:29:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fdfcefe2864cf88b8aff2040947086a0456526859dd269b2a1e7c26df4c0c859`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `seowriting.php:570` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajaxWebhook is [NO-GUARD | HIGH] with guard=wp_ajax_nopriv_seowriting-notify,wp_ajax_seowriting-notify and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `seowriting.php:417` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/seowriting.php
+++ b/seowriting.php
@@ -417 +417 @@
+            // FIX: use an allowlist; validate_file($post) and restrict to a known base dir
             $post = @file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          seowriting
Version:         1.12.5
Finding:         broken_access_control via content / user write
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      $post_id = wp_update_post($new_post, true);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
