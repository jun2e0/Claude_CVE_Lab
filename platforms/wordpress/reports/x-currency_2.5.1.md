# Vulnerability Scan Report — `x-currency` v2.5.1

- Generated: 2026-08-03 10:21:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2ed354bb99b6005ccc1224c4453bc6fee0aa891a15394b53ce09c7a49a9b2b81`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟠 CONTENT_DELETE — `app/Http/Controllers/SwitcherController.php:165` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_delete_post with no sanitizer/guard on the path. Dataflow: CONTENT_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_post

**Suggested fix (diff):**

```diff
--- a/app/Http/Controllers/SwitcherController.php
+++ b/app/Http/Controllers/SwitcherController.php
@@ -165 +165 @@
+        // FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
         wp_delete_post( intval( $wp_rest_request->get_param( 'id' ) ) );
```

### 🟢 LFI — `app/Http/Controllers/SwitcherController.php:76` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/Http/Controllers/SwitcherController.php
+++ b/app/Http/Controllers/SwitcherController.php
@@ -76 +76 @@
+// FIX: use an allowlist; validate_file($dto) and restrict to a known base dir
 $dto->set_content( file_get_contents( $content_path ) );
```

---

```
======================================
Round Summary

Target:          x-currency
Version:         2.5.1
Finding:         content_delete via wp_delete_post
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_delete_post( intval( $wp_rest_request->get_param( 'id' ) ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
