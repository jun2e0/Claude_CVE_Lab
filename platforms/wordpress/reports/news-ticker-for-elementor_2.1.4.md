# Vulnerability Scan Report — `news-ticker-for-elementor` v2.1.4

- Generated: 2026-07-27 12:05:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `474e207b01f4125f3904075e2af54bbe666b9f656d4659546f77f66d5bdb1e29`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/admin-pages.php:53` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/admin-pages.php
+++ b/admin/admin-pages.php
@@ -53 +53 @@
+	        // FIX: esc_html( $_GET['settings-updated'] )   /* or esc_attr / wp_kses_post depending on context */
 	        <?php if ( ! empty( $_GET['settings-updated'] ) ) echo '<div id="message" class="updated"><p><strong>' . __( 'Custom CSS updated.' ) . '</strong></p></div>'; ?>
```

### 🟠 XSS — `admin/admin-pages.php:82` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/admin-pages.php
+++ b/admin/admin-pages.php
@@ -82 +82 @@
+	        // FIX: esc_html( $_GET['settings-updated'] )   /* or esc_attr / wp_kses_post depending on context */
 	        <?php if ( ! empty( $_GET['settings-updated'] ) ) echo '<div id="message" class="updated"><p><strong>' . __( 'Custom JS updated.' ) . '</strong></p></div>'; ?>
```

### 🟣 BROKEN_ACCESS_CONTROL — `class-plugin-deactivate-feedback.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbelnt_goodbye_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax goodbye_form_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          news-ticker-for-elementor
Version:         2.1.4
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      <?php if ( ! empty( $_GET['settings-updated'] ) ) echo '<div id="message" class=
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
