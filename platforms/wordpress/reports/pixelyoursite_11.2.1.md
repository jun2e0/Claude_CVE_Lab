# Vulnerability Scan Report — `pixelyoursite` v11.2.1

- Generated: 2026-07-31 01:53:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `aa3840cf930beb7a52d42f19640bebc789c361e37b059ec2ba3f6ad8d63f94ea`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 4 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 9 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/class-plugin-updater.php:454` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-plugin-updater.php
+++ b/includes/class-plugin-updater.php
@@ -454 +454 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request    = wp_remote_post( $this->api_url,
```

### 🔵 RCE — `includes/class-pys.php:174` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-pys.php
+++ b/includes/class-pys.php
@@ -174 +174 @@
+                    // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $logger ) + allowlist
                     call_user_func($logger);
```

### 🔵 RCE — `includes/class-pys.php:176` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-pys.php
+++ b/includes/class-pys.php
@@ -176 +176 @@
+                    // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $logger[0] ) + allowlist
                     call_user_func([$logger[0], $logger[1]]);
```

### 🔵 RCE — `includes/class-pys.php:186` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-pys.php
+++ b/includes/class-pys.php
@@ -186 +186 @@
+                        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $logger ) + allowlist
                         call_user_func($logger);
```

### 🔵 RCE — `includes/class-pys.php:188` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-pys.php
+++ b/includes/class-pys.php
@@ -188 +188 @@
+                        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $logger[0] ) + allowlist
                         call_user_func([$logger[0], $logger[1]]);
```

### ⚪ HEADER_INJECTION — `modules/facebook/PYSServerEventHelper.php:52` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/facebook/PYSServerEventHelper.php
+++ b/modules/facebook/PYSServerEventHelper.php
@@ -52 +52 @@
+						// FIX: strip CR/LF and sanitize before header( $fbc )
 						setcookie( "_fbc", self::$fbc, 2147483647, '/', PYS()->general_domain );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-fixed-notices.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pys_fixed_notice_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax catchOnCloseNotice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-fixed-notices.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pys_fixed_notice_opt_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax allCloseNotice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ DESERIALIZE — `includes/class-plugin-updater.php:463` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom-df, semgrep) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/class-plugin-updater.php
+++ b/includes/class-plugin-updater.php
@@ -463 +463 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize( $version_info->sections );
```

### ⚫ SSRF — `includes/class-optin-notices.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-optin-notices.php
+++ b/includes/class-optin-notices.php
@@ -52 +52 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://www.pixelyoursite.com', array(
```

### ⚫ DESERIALIZE — `modules/facebook/facebook-server-async-task.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/facebook/facebook-server-async-task.php
+++ b/modules/facebook/facebook-server-async-task.php
@@ -39 +39 @@
+            // FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
             $data = unserialize(base64_decode($_POST['data']), ['allowed_classes' => [
```

---

```
======================================
Round Summary

Target:          pixelyoursite
Version:         11.2.1
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      8  FalsePositives(x-verified): 3
Root Cause:      $request    = wp_remote_post( $this->api_url,
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
