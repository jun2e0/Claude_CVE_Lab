# Vulnerability Scan Report — `eps-301-redirects` v2.85

- Generated: 2026-07-24 17:21:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `260bf363cd4f474ab7e43dd737e52462563653b43ea173c8216531a698aeb29c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `eps-301-redirects.php:865` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/eps-301-redirects.php
+++ b/eps-301-redirects.php
@@ -865 +865 @@
+      // FIX: esc_html( $_POST['id'] )   /* or esc_attr / wp_kses_post depending on context */
       if (!isset($_POST['id'])) exit();
```

### 🟣 BROKEN_ACCESS_CONTROL — `eps-301-redirects.php:81` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eps_dismiss_pointer`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_pointer_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `eps-301-redirects.php:871` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/eps-301-redirects.php
+++ b/eps-301-redirects.php
@@ -871 +871 @@
+      // FIX: esc_html( $_POST['id'] )   /* or esc_attr / wp_kses_post depending on context */
       echo json_encode(array('id' => intval($_POST['id'])));
```

---

```
======================================
Round Summary

Target:          eps-301-redirects
Version:         2.85
Finding:         xss via die/exit
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      if (!isset($_POST['id'])) exit();
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
