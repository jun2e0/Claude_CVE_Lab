# Vulnerability Scan Report — `magical-addons-for-elementor` v1.4.6

- Generated: 2026-08-06 00:28:55Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `5a066107e5cb7a0c1297dcf85d86a96a1a1bb2f1eeafe70e0ff5b51852d808ab`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 6 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/functions.php:514` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -514 +514 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🔶 XSS — `includes/extra/custom-code/views/conditions-meta-box.php:18` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=mgporv_active)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/extra/custom-code/views/conditions-meta-box.php:26` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=mgporv_active)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/extra/custom-code/views/conditions-meta-box.php:38` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=mgporv_active)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/extra/custom-code/views/conditions-meta-box.php:46` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=mgporv_active)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/extra/custom-code/views/conditions-meta-box.php:61` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=mgporv_active)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/extra/custom-code/views/conditions-meta-box.php:69` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=mgporv_active)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          magical-addons-for-elementor
Version:         1.4.6
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
