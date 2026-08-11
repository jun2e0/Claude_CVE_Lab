# Vulnerability Scan Report — `easy-timer` v5.0

- Generated: 2026-08-11 04:11:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dd9c8237434ab4264d96e6997c5b1a96439c7ea138a195136037611299b9464d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 XSS — `options-page.php:15` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options-page.php
+++ b/options-page.php
@@ -15 +15 @@
+// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="updated-notice"><p><strong>'.($_GET['action'] == 'reset' ? __('Options reset.', 'easy-timer') : __('Options deleted.', 'easy-timer')).'</strong></p></div>
```

### 🔵 XSS — `options-page.php:50` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options-page.php
+++ b/options-page.php
@@ -50 +50 @@
+// FIX: esc_html( $_POST['submit'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if (isset($_POST['submit'])) { echo '<div class="updated-notice"><p><strong>'.__('Settings saved.', 'easy-timer').'</strong></p></div>'; } ?>
```

## Cross-verified false positives

### ⚫ XSS — `options-page.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options-page.php
+++ b/options-page.php
@@ -18 +18 @@
+// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 <form method="post" name="easy-timer" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>">
```

### ⚫ XSS — `options-page.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options-page.php
+++ b/options-page.php
@@ -52 +52 @@
+// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 <form method="post" name="easy-timer" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>">
```

---

```
======================================
Round Summary

Target:          easy-timer
Version:         5.0
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      echo '<div class="updated-notice"><p><strong>'.($_GET['action'] == 'reset' ? __(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
