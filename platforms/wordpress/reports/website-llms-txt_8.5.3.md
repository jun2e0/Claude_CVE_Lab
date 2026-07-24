# Vulnerability Scan Report — `website-llms-txt` v8.5.3

- Generated: 2026-07-24 04:43:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8f0896ce91a7d50b052c0a43532ea5b4c5c8f637974f2c564541305dbfcb4e87`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🔵 FILE_UPLOAD — `includes/class-llms-md.php:141` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-llms-md.php
+++ b/includes/class-llms-md.php
@@ -141 +141 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             $uploaded = wp_handle_upload( $_FILES['md_file'], [
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-llms-core.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_llms_vk_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_llms_vk_banner() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          website-llms-txt
Version:         8.5.3
Finding:         file_upload via wp_handle_upload
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $uploaded = wp_handle_upload( $_FILES['md_file'], [
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
