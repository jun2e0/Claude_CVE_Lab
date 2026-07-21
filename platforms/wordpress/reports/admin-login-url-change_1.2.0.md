# Vulnerability Scan Report — `admin-login-url-change` v1.2.0

- Generated: 2026-07-19 08:04:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `848ce78d82f2c3a0bd8cdbbb1c95292c452b3a23a60948bfd31b15a2adc2b763`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 XSS — `includes/class-aluc-login-handler.php:236` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-aluc-login-handler.php
+++ b/includes/class-aluc-login-handler.php
@@ -236 +236 @@
+                                        // FIX: esc_html( $slug )   /* or esc_attr / wp_kses_post depending on context */
                                         <span class="aluc-check-icon <?php echo $slug ? 'ok' : 'no'; ?>">
```

### 🔵 XSS — `includes/class-aluc-login-handler.php:237` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-aluc-login-handler.php
+++ b/includes/class-aluc-login-handler.php
@@ -237 +237 @@
+                                            // FIX: esc_html( $slug )   /* or esc_attr / wp_kses_post depending on context */
                                             <svg viewBox="0 0 24 24"><path d="<?php echo $slug ? 'M9 16.17L4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z' : 'M19 6.41L17.59 5 12 10.59 6.41 5 5 6.41 10.59 12 5 17.59 6.41 19 12 13.41 17.59 19 19 17.59 13.41 12z'; ?>"/></svg>
```

## Cross-verified false positives

### ⚫ XSS — `includes/class-aluc-login-handler.php:205` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-aluc-login-handler.php
+++ b/includes/class-aluc-login-handler.php
@@ -205 +205 @@
+                                            // FIX: esc_html( $slug )   /* or esc_attr / wp_kses_post depending on context */
                                             value="<?php echo esc_attr( $slug ); ?>"
```

### ⚫ XSS — `includes/class-aluc-login-handler.php:543` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-aluc-login-handler.php
+++ b/includes/class-aluc-login-handler.php
@@ -543 +543 @@
+                    // FIX: esc_html( $slug )   /* or esc_attr / wp_kses_post depending on context */
                     <span class="aluc-status-ok"><?php echo $slug ? esc_html( $slug ) : '<span class="aluc-status-warn">' . esc_html__('Not set', 'admin-login-url-change') . '</span>'; ?></span>
```

---

```
======================================
Round Summary

Target:          admin-login-url-change
Version:         1.2.0
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      <span class="aluc-check-icon <?php echo $slug ? 'ok' : 'no'; ?>">
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
