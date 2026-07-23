# Vulnerability Scan Report — `pixelyoursite` v11.2.1

- Generated: 2026-07-23 01:41:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `aa3840cf930beb7a52d42f19640bebc789c361e37b059ec2ba3f6ad8d63f94ea`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 4 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 DESERIALIZE — `includes/class-plugin-updater.php:463` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/class-plugin-updater.php
+++ b/includes/class-plugin-updater.php
@@ -463 +463 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize( $version_info->sections );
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
Finding:         deserialize via maybe_unserialize
Status:          likely_true_positive_dataflow
Candidates:      8  FalsePositives(x-verified): 1
Root Cause:      $version_info->sections = maybe_unserialize( $version_info->sections );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
