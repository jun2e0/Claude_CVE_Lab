# Vulnerability Scan Report — `best-woocommerce-feed` v7.6.2

- Generated: 2026-07-22 08:16:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7428115f3a67826288d014147f62109d6ef918b8dbe86e393c4f44790092d457`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/library/google/auth/src/CredentialsLoader.php:74` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/library/google/auth/src/CredentialsLoader.php
+++ b/includes/library/google/auth/src/CredentialsLoader.php
@@ -74 +74 @@
+        // FIX: use an allowlist; validate_file($jsonKey) and restrict to a known base dir
         $jsonKey = \file_get_contents($path);
```

### 🟠 LFI — `includes/library/google/auth/src/CredentialsLoader.php:101` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/library/google/auth/src/CredentialsLoader.php
+++ b/includes/library/google/auth/src/CredentialsLoader.php
@@ -101 +101 @@
+        // FIX: use an allowlist; validate_file($jsonKey) and restrict to a known base dir
         $jsonKey = \file_get_contents($path);
```

### 🟠 LFI — `includes/library/google/auth/src/CredentialsLoader.php:228` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/library/google/auth/src/CredentialsLoader.php
+++ b/includes/library/google/auth/src/CredentialsLoader.php
@@ -228 +228 @@
+        // FIX: use an allowlist; validate_file($jsonKey) and restrict to a known base dir
         $jsonKey = \file_get_contents($path);
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-rex-product-telemetry.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rex_feed_save_optin_preference`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_save_optin_preference() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/class-rex-product-feed-setup-wizard-ajax.php:482` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-rex-product-feed-setup-wizard-ajax.php
+++ b/includes/class-rex-product-feed-setup-wizard-ajax.php
@@ -482 +482 @@
+// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($result);
```

---

```
======================================
Round Summary

Target:          best-woocommerce-feed
Version:         7.6.2
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      $jsonKey = \file_get_contents($path);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
