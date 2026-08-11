# Vulnerability Scan Report — `mail-integration-365` v1.9.2

- Generated: 2026-08-11 22:39:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cf71df6f65902d67d5e6307183a775fb3777f85921b057e9df914325ae773d57`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `classes/mail_integration_365/admin.php:549` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/mail_integration_365/admin.php
+++ b/classes/mail_integration_365/admin.php
@@ -549 +549 @@
+                    // FIX: esc_html( $_GET["error_description"] )   /* or esc_attr / wp_kses_post depending on context */
                     echo esc_html__($_GET["error_description"]);
```

### 🔶 XSS — `views/admin_settings.php:43` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=mail-integration-365-oauth2-auth-url)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/mail_integration_365/mail.php:156` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_access_token, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          mail-integration-365
Version:         1.9.2
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      echo esc_html__($_GET["error_description"]);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
