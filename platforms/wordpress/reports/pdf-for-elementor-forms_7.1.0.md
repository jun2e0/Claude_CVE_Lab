# Vulnerability Scan Report — `pdf-for-elementor-forms` v7.1.0

- Generated: 2026-07-25 02:41:04Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `c666301ed0db4797f0eb249edba586c1fd75678d7e3a68261c7e297fa68e78c7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `backend/ajax.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pdf_reset_template`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax pdf_reset_template() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `yeekit/document.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yeekit_dismiss_noty`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_noty() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `backend/settings.php:378` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/backend/settings.php
+++ b/backend/settings.php
@@ -378 +378 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$uploaded = wp_handle_upload($file, $overrides);
```

---

```
======================================
Round Summary

Target:          pdf-for-elementor-forms
Version:         7.1.0
Finding:         broken_access_control via authed-ajax:pdf_reset_template
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_pdf_reset_template -> pdf_reset_template()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
