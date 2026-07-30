# Vulnerability Scan Report — `custom-user-registration-fields-tutor-lms` v1.4

- Generated: 2026-07-30 01:36:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6dc035b747a35298c341526a0bcd0c1c5d71a36f40ac90a2b738fd5b564b7bab`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🔵 XSS — `tutor-lms-custom-user-registration-fields.php:437` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/tutor-lms-custom-user-registration-fields.php
+++ b/tutor-lms-custom-user-registration-fields.php
@@ -437 +437 @@
+			   // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 			   class="nav-tab <?php echo 'student' === $tab ? 'nav-tab-active' : ''; ?>">
```

### 🔵 XSS — `tutor-lms-custom-user-registration-fields.php:441` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/tutor-lms-custom-user-registration-fields.php
+++ b/tutor-lms-custom-user-registration-fields.php
@@ -441 +441 @@
+			   // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 			   class="nav-tab <?php echo 'instructor' === $tab ? 'nav-tab-active' : ''; ?>">
```

---

```
======================================
Round Summary

Target:          custom-user-registration-fields-tutor-lms
Version:         1.4
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      class="nav-tab <?php echo 'student' === $tab ? 'nav-tab-active' : ''; ?>">
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
