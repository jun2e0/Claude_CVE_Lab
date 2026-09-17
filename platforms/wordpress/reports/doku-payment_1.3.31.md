# Vulnerability Scan Report — `doku-payment` v1.3.31

- Generated: 2026-09-17 13:26:52Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5d9e972aade64b83945b6f5be13af8deee6686baed0d0b9ae9f77b354e380a9e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 3 |

## Findings (candidates / confirmed)

### 🟠 AUTH_BYPASS — `Service/JokulNotificationService.php:97` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `loose_secret_compare`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches loose_secret_compare with no sanitizer/guard on the path. Dataflow: AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches loose_secret_compare

**Suggested fix (diff):**

```diff
--- a/Service/JokulNotificationService.php
+++ b/Service/JokulNotificationService.php
@@ -97 +97 @@
+            // FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
             if ($signature == $headerData['signature'][0]) {
```

### 🟠 AUTH_BYPASS — `Service/JokulQrisNotificationService.php:99` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `loose_secret_compare`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches loose_secret_compare with no sanitizer/guard on the path. Dataflow: AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches loose_secret_compare

**Suggested fix (diff):**

```diff
--- a/Service/JokulQrisNotificationService.php
+++ b/Service/JokulQrisNotificationService.php
@@ -99 +99 @@
+            // FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
             if ($signature == $headerData['signature'][0]) {
```

### 🔶 AUTH_BYPASS — `Service/JokulNotificationService.php:123` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with == not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with == not hash_equals (HIGH) from REST-PARAM in getNotification - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `Service/JokulQrisNotificationService.php:104` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with == not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with == not hash_equals (HIGH) from REST-PARAM in getQrisNotification - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `Service/JokulQrisNotificationService.php:126` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with == not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with == not hash_equals (HIGH) from REST-PARAM in getQrisNotification - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          doku-payment
Version:         1.3.31
Finding:         auth_bypass via loose_secret_compare
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      if ($signature == $headerData['signature'][0]) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
