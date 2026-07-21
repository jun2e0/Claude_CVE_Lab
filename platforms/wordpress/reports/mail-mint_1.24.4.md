# Vulnerability Scan Report — `mail-mint` v1.24.4

- Generated: 2026-07-20 15:42:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a73f22ce0edd267a3c375abdef3d231dba4061bc4e64e8a8cfbd94c8fb092e2a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `app/Internal/Shortcodes/FormPreview.php:297` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/app/Internal/Shortcodes/FormPreview.php
+++ b/app/Internal/Shortcodes/FormPreview.php
@@ -297 +297 @@
+// FIX: esc_html( $custom_css )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo wp_strip_all_tags( $custom_css ); ?>
```

### 🟠 LFI — `app/Utilities/Integrations/EmailBounce.php:153` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/Utilities/Integrations/EmailBounce.php
+++ b/app/Utilities/Integrations/EmailBounce.php
@@ -153 +153 @@
+        // FIX: use an allowlist; validate_file($post_data) and restrict to a known base dir
         $post_data = file_get_contents('php://input');
```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Internal/Admin/Page/HomeScreen.php:49` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mint_delete_promotional_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax mint_delete_promotional_banner() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          mail-mint
Version:         1.24.4
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      <?php echo wp_strip_all_tags( $custom_css ); ?>
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
