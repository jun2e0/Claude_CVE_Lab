# Vulnerability Scan Report — `all-in-one-favicon` v4.8

- Generated: 2026-07-29 11:59:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `949deba7886e1419df30f5515add3f9f75fb6a3e9a048ac3d01af56ccdd498d7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/aio-favicon-backend.php:506` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/aio-favicon-backend.php
+++ b/includes/aio-favicon-backend.php
@@ -506 +506 @@
+    // FIX: esc_html( $currentLocation )   /* or esc_attr / wp_kses_post depending on context */
     echo $currentLocation;
```

### 🟡 DESERIALIZE — `includes/donationloader.php:150` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/donationloader.php
+++ b/includes/donationloader.php
@@ -150 +150 @@
+// FIX: json_decode($response) OR unserialize($response, ['allowed_classes' => false])
 $response = unserialize($response);
```

### 🟡 XSS — `includes/donationloader.php:158` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/donationloader.php
+++ b/includes/donationloader.php
@@ -158 +158 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo $response;
```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `includes/aio-favicon-backend.php:270` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/aio-favicon-backend.php
+++ b/includes/aio-favicon-backend.php
@@ -270 +270 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $file = wp_handle_upload($_FILES[$icoName], $overrides);
```

### ⚫ OPEN_REDIRECT — `includes/aio-favicon-backend.php:289` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/aio-favicon-backend.php
+++ b/includes/aio-favicon-backend.php
@@ -289 +289 @@
+    // FIX: wp_safe_redirect( wp_validate_redirect( $referrer, home_url() ) )
     wp_redirect($referrer . '&aioFaviconUpdateSettings');
```

### ⚫ OPEN_REDIRECT — `includes/aio-favicon-backend.php:324` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/aio-favicon-backend.php
+++ b/includes/aio-favicon-backend.php
@@ -324 +324 @@
+    // FIX: wp_safe_redirect( wp_validate_redirect( $referrer, home_url() ) )
     wp_redirect($referrer . '&aioFaviconDeleteSettings');
```

---

```
======================================
Round Summary

Target:          all-in-one-favicon
Version:         4.8
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 3
Root Cause:      echo $currentLocation;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
