# Vulnerability Scan Report — `form-maker` v1.15.44

- Generated: 2026-07-24 08:27:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `90936a6d69e4ff28bba4376d719900395f834b5f38ef5187249c163167ceeb59`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 OPEN_REDIRECT — `frontend/models/form_maker.php:1402` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/frontend/models/form_maker.php
+++ b/frontend/models/form_maker.php
@@ -1402 +1402 @@
+      // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
       wp_redirect( $redirect_url );
```

### 🔵 OPEN_REDIRECT — `frontend/models/form_maker.php:1321` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/frontend/models/form_maker.php
+++ b/frontend/models/form_maker.php
@@ -1321 +1321 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
         wp_redirect( $redirect_url ); exit;
```

### ⚪ OPEN_REDIRECT — `frontend/models/form_maker.php:2853` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/frontend/models/form_maker.php
+++ b/frontend/models/form_maker.php
@@ -2853 +2853 @@
+      // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
       wp_redirect( $redirect_url );
```

### ⚪ OPEN_REDIRECT — `frontend/models/form_maker.php:4646` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/frontend/models/form_maker.php
+++ b/frontend/models/form_maker.php
@@ -4646 +4646 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
         wp_redirect( $redirect_url );
```

### 🟣 BROKEN_ACCESS_CONTROL — `form-maker.php:267` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_db_full_privileged_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax dismiss_db_full_privileged_notice_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `framework/TWWebinar.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tenweb_webinar_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `form-maker.php:1730` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/form-maker.php
+++ b/form-maker.php
@@ -1730 +1730 @@
+    // FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
     $payload = @file_get_contents('php://input');
```

### ⚫ SSRF — `wd/includes/api.php:38` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/wd/includes/api.php
+++ b/wd/includes/api.php
@@ -38 +38 @@
+    // FIX: wp_http_validate_url( $response ) + host allowlist before the request
     $response = wp_remote_get("https://api.web-dorado.com/hash/" . $_SERVER['REMOTE_ADDR'] . "/" . $_SERVER['HTTP_HOST']);
```

---

```
======================================
Round Summary

Target:          form-maker
Version:         1.15.44
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 2
Root Cause:      wp_redirect( $redirect_url );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
