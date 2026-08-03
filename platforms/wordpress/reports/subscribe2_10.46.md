# Vulnerability Scan Report — `subscribe2` v10.46

- Generated: 2026-08-03 10:10:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `06e1860f7a1d03e9f3defc7ca3efa4135cc627b6eafb8aee881bd79fb7eb48bc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class-s2-core.php:2354` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:s2_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax s2_dismiss_notice_handler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `admin/send-email.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/send-email.php
+++ b/admin/send-email.php
@@ -65 +65 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $uploads[] = wp_handle_upload(
```

### ⚫ XSS — `classes/class-s2-core.php:2387` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-s2-core.php
+++ b/classes/class-s2-core.php
@@ -2387 +2387 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				echo esc_html( $this->prepare_export( sanitize_text_field( $_POST['exportcsv'] ) ) );
```

---

```
======================================
Round Summary

Target:          subscribe2
Version:         10.46
Finding:         broken_access_control via authed-ajax:s2_dismiss_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      wp_ajax_s2_dismiss_notice -> s2_dismiss_notice_handler()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
