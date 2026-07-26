# Vulnerability Scan Report — `contact-form-to-brevo` v1.1.1

- Generated: 2026-07-26 15:09:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fa87e4f13edab62f7ca079f5c0f8c83a6312c5a1919796b989a6fbd662e0e1cb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🔵 DESERIALIZE — `inc/Base/CFB_PSD_Settings.php:31` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 3 engines agree input reaches maybe_unserialize, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/Base/CFB_PSD_Settings.php
+++ b/inc/Base/CFB_PSD_Settings.php
@@ -31 +31 @@
+			// FIX: json_decode($cfb_psd_fields) OR unserialize($cfb_psd_fields, ['allowed_classes' => false])
 			$cfb_psd_fields = isset( $_REQUEST['cfb_psd_fields']) ? (array) maybe_unserialize($_REQUEST['cfb_psd_fields']) : array();
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Base/CFB_PSD_Integration.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cfb_psd_dismiss_pro_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax cfb_psd_dismiss_pro_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          contact-form-to-brevo
Version:         1.1.1
Finding:         deserialize via maybe_unserialize
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $cfb_psd_fields = isset( $_REQUEST['cfb_psd_fields']) ? (array) maybe_unserializ
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
