# Vulnerability Scan Report — `portfolio-wp` v2.2.2

- Generated: 2026-08-30 23:06:16Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e45ba2ad467d61ab6bb6b6b590795a613affaa7abe1db8e06a4d877bc9fba542`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 XSS — `classes/crp-ajax.php:5` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/crp-ajax.php
+++ b/classes/crp-ajax.php
@@ -5 +5 @@
+    // FIX: esc_html( $_GET['gkit_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
     if (!isset($_GET['gkit_nonce'])) die("Hmm... looks like you didn't send any credentials... No CSRF for you! ");
```

### 🔵 XSS — `classes/crp-ajax.php:84` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/crp-ajax.php
+++ b/classes/crp-ajax.php
@@ -84 +84 @@
+    // FIX: esc_html( $_POST['gkit_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
     if (!isset($_POST['gkit_nonce'])) die("Hmm... looks like you didn't send any credentials... No CSRF for you! ");
```

## Cross-verified false positives

### ⚫ XSS — `classes/crp-ajax.php:6` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/crp-ajax.php
+++ b/classes/crp-ajax.php
@@ -6 +6 @@
+    // FIX: esc_html( $_GET['gkit_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
     if (!wp_verify_nonce(sanitize_key($_GET['gkit_nonce']), 'gkit_nonce')) die("Hmm... looks like you sent invalid credentials... No CSRF for you! ");
```

### ⚫ XSS — `classes/crp-ajax.php:85` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/crp-ajax.php
+++ b/classes/crp-ajax.php
@@ -85 +85 @@
+    // FIX: esc_html( $_POST['gkit_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
     if (!wp_verify_nonce(sanitize_key($_POST['gkit_nonce']), 'gkit_nonce')) die("Hmm... looks like you sent invalid credentials... No CSRF for you! ");
```

---

```
======================================
Round Summary

Target:          portfolio-wp
Version:         2.2.2
Finding:         xss via die/exit
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      if (!isset($_GET['gkit_nonce'])) die("Hmm... looks like you didn't send any cred
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
