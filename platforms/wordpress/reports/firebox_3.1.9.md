# Vulnerability Scan Report — `firebox` v3.1.9

- Generated: 2026-07-20 16:41:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5ef6cbc5b24331d32807d4a1389488ad56347947d8cdc1c87cd40711c0175e62`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `Inc/Core/Admin/Admin.php:206` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Inc/Core/Admin/Admin.php
+++ b/Inc/Core/Admin/Admin.php
@@ -206 +206 @@
+// FIX: use an allowlist; validate_file($filename) and restrict to a known base dir
 readfile($filename);
```

### 🔵 LFI — `Inc/Core/Controllers/BoxImport.php:86` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Inc/Core/Controllers/BoxImport.php
+++ b/Inc/Core/Controllers/BoxImport.php
@@ -86 +86 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		$data = file_get_contents($file['tmp_name']);
```

### 🟣 BROKEN_ACCESS_CONTROL — `Inc/Core/Form/Ajax.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:fb_form_submit`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler fb_form_submit() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['fbox_js_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Inc/Core/Form/Ajax.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:fb_form_submit`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax fb_form_submit() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `Inc/Framework/Inc/Admin/Library/Templates.php:191` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Inc/Framework/Inc/Admin/Library/Templates.php
+++ b/Inc/Framework/Inc/Admin/Library/Templates.php
@@ -191 +191 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($templates_url, ['timeout' => 8]);
```

---

```
======================================
Round Summary

Target:          firebox
Version:         3.1.9
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      readfile($filename);
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
