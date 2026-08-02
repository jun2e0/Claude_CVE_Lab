# Vulnerability Scan Report — `ecwid-shopping-cart` v7.0.8

- Generated: 2026-08-02 04:41:16Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `a03b198098fb19ea2f9c55f8d0e8b50512126e75d30c577898e186e1ed207fd2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `ecwid-shopping-cart.php:56` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ecwid_hide_vote_message`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ecwid_hide_vote_message() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `templates/ecwid-admin.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/ecwid-admin.php
+++ b/templates/ecwid-admin.php
@@ -15 +15 @@
+		// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo esc_html( sprintf( '#%s { display: block; }', sanitize_text_field( wp_unslash( $_GET['page'] ) ) ) );
```

### ⚫ XSS — `templates/help.php:209` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/help.php
+++ b/templates/help.php
@@ -209 +209 @@
+					// FIX: esc_html( $_GET['contact_us_subject'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo esc_html( sanitize_text_field( wp_unslash( $_GET['contact_us_subject'] ) ) );}
```

### ⚫ XSS — `templates/help.php:215` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/help.php
+++ b/templates/help.php
@@ -215 +215 @@
+					// FIX: esc_html( $_GET['contact_us_message'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo esc_textarea( sanitize_text_field( wp_unslash( $_GET['contact_us_message'] ) ) );
```

---

```
======================================
Round Summary

Target:          ecwid-shopping-cart
Version:         7.0.8
Finding:         broken_access_control via authed-ajax:ecwid_hide_vote_message
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      wp_ajax_ecwid_hide_vote_message -> ecwid_hide_vote_message()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
