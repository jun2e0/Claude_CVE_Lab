# Vulnerability Scan Report — `picu` v3.8.0

- Generated: 2026-07-20 14:45:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4c427cb724b8aeb83fe4bd7d386c86b3c896e2c47eaf99ac477018774adeb5a8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 3 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `backend/includes/picu-helper.php:888` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $post_id)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/backend/includes/picu-helper.php
+++ b/backend/includes/picu-helper.php
@@ -888 +888 @@
+// FIX: sanitize_file_name( basename( $full_path ) ) + base-dir containment check
 if ( file_put_contents( $full_path, $proof_file_content ) === false ) {
```

### 🟢 XSS — `backend/includes/picu-helper.php:898` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $post_id)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/backend/includes/picu-helper.php
+++ b/backend/includes/picu-helper.php
@@ -898 +898 @@
+// FIX: esc_html( $proof_file_content )   /* or esc_attr / wp_kses_post depending on context */
 echo $proof_file_content;
```

### 🟣 BROKEN_ACCESS_CONTROL — `frontend/includes/save-collection.php:136` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:picu_send_selection`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler picu_send_selection() reads/renders post content or meta, writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `frontend/includes/save-collection.php:135` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:picu_send_selection`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax picu_send_selection() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `backend/includes/picu-ajax.php:56` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:picu_save_telemetry_nag_state`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax picu_save_telemetry_nag_state() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          picu
Version:         3.8.0
Finding:         path_traversal via file_put_contents
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      if ( file_put_contents( $full_path, $proof_file_content ) === false ) {
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
