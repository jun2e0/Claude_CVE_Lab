# Vulnerability Scan Report — `memberful-wp` v1.80.0

- Generated: 2026-07-17 05:16:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d5ae65e53bf47ef0df8ba16e36cdd7e68ce1c25e6baa8f610a8075a23ea193c4`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### ⚪ LFI — `src/endpoints/webhook.php:36` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/endpoints/webhook.php
+++ b/src/endpoints/webhook.php
@@ -36 +36 @@
+    // FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
     $payload = file_get_contents('php://input');
```

### ⚪ LFI — `src/endpoints/webhook.php:90` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/endpoints/webhook.php
+++ b/src/endpoints/webhook.php
@@ -90 +90 @@
+    // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
     return file_get_contents( 'php://input' );
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/expiry_banner.php:5` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:memberful_dismiss_expiry_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax memberful_wp_ajax_dismiss_expiry_banner() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `views/bulk_protect.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/bulk_protect.php
+++ b/views/bulk_protect.php
@@ -11 +11 @@
+      // FIX: esc_html( $_GET['error'] )   /* or esc_attr / wp_kses_post depending on context */
       <p><?php echo esc_html( $_GET['error'] ); ?></p>
```

---

```
======================================
Round Summary

Target:          memberful-wp
Version:         1.80.0
Finding:         lfi via file_get_contents
Status:          needs_review
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      $payload = file_get_contents('php://input');
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
