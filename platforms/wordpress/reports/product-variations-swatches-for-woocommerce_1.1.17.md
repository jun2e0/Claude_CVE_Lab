# Vulnerability Scan Report — `product-variations-swatches-for-woocommerce` v1.1.17

- Generated: 2026-07-22 08:48:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8da85ec81cd6c736e8bbf8c856f70880a828fee2eaa3ac8ea80cca17bbacb7d7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🔵 LFI — `includes/admin/settings.php:1232` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings.php
+++ b/includes/admin/settings.php
@@ -1232 +1232 @@
+			// FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
 			$file_content = file_get_contents( $import['tmp_name'] );// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/setting-global-attrs.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:vi_wvps_save_global_attrs`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_attr() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/compatible/dokan.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dokan_save_attributes`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_swatches_settings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          product-variations-swatches-for-woocommerce
Version:         1.1.17
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $file_content = file_get_contents( $import['tmp_name'] );// phpcs:ignore WordPre
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
