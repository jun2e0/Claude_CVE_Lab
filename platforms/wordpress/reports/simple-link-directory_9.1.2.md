# Vulnerability Scan Report — `simple-link-directory` v9.1.2

- Generated: 2026-07-25 03:01:30Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `a41f082e730c0884f5f2e420b28543a815c2715ed061f0cef8e1ca3b35ec9d22`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 LFI — `qc-op-directory-import.php:106` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/qc-op-directory-import.php
+++ b/qc-op-directory-import.php
@@ -106 +106 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 $file = fopen($tmpName, "r");
```

### 🟣 BROKEN_ACCESS_CONTROL — `class-plugin-deactivate-feedback.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:goodbye_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax goodbye_form_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `qc-opd-ajax-stuffs.php:143` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:qcopd_upvote_action`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler qcopd_upvote_ajax_action_stuff() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['qc-opd'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `qc-opd-ajax-stuffs.php:142` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:qcopd_upvote_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax qcopd_upvote_ajax_action_stuff() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ PATH_TRAVERSAL — `qc-op-directory-import.php:177` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/qc-op-directory-import.php
+++ b/qc-op-directory-import.php
@@ -177 +177 @@
+// FIX: sanitize_file_name( basename( $movefile['file'] ) ) + base-dir containment check
 unlink($movefile['file']);
```

### ⚫ FILE_UPLOAD — `qc-op-directory-import.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/qc-op-directory-import.php
+++ b/qc-op-directory-import.php
@@ -101 +101 @@
+                                        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                                         $movefile = wp_handle_upload($uploadedfile, $upload_overrides);
```

---

```
======================================
Round Summary

Target:          simple-link-directory
Version:         9.1.2
Finding:         lfi via fopen
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 2
Root Cause:      $file = fopen($tmpName, "r");
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
