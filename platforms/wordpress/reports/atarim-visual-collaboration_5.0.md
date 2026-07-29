# Vulnerability Scan Report — `atarim-visual-collaboration` v5.0

- Generated: 2026-07-29 07:22:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `647e189aa138a38ce92c84fe0c767190bf45f375a959523f9a4cf1caed92da3c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-ajax-functions.php:64` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:avcf_set_user_consent_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax avcf_set_user_consent_status() writes state with no capability/ownership check (guards=['logged_in']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/class-ajax-functions.php:85` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-ajax-functions.php
+++ b/includes/class-ajax-functions.php
@@ -85 +85 @@
+    // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
     $data = json_decode(file_get_contents('php://input'), true);
```

---

```
======================================
Round Summary

Target:          atarim-visual-collaboration
Version:         5.0
Finding:         broken_access_control via authed-ajax:avcf_set_user_consent_status
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_avcf_set_user_consent_status -> avcf_set_user_consent_status()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
