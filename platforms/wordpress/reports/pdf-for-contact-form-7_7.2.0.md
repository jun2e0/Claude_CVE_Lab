# Vulnerability Scan Report — `pdf-for-contact-form-7` v7.2.0

- Generated: 2026-09-16 01:48:58Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `54b0fa5ab9d55242642d92d9f5b4430b0c05d77a087e75723d0e079ec479fda0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 6 |
| 🟣 authz_review | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `backend/ajax.php:44` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/backend/ajax.php
+++ b/backend/ajax.php
@@ -44 +44 @@
+// FIX: use an allowlist; validate_file($json_content) and restrict to a known base dir
 $json_content = file_get_contents($path);
```

### 🟢 FILE_DELETE — `backend/settings.php:395` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/backend/settings.php
+++ b/backend/settings.php
@@ -395 +395 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file($uploaded['file']);
```

### 🟢 FILE_DELETE — `backend/settings.php:399` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/backend/settings.php
+++ b/backend/settings.php
@@ -399 +399 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file($uploaded['file']);
```

### 🟣 BROKEN_ACCESS_CONTROL — `backend/ajax.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pdf_reset_template`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax pdf_reset_template() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `yeekit/document.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yeekit_dismiss_noty`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_noty() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `backend/dropbox_api.php:28` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=_yeepdf_dropbox_api_token_refresh_token, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `contact-form-7/index.php:760` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_yeepdf_datas, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `contact-form-7/index.php:763` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_yeepdf_datas_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `contact-form-7/index.php:767` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_yeepdf_logic, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `yeekit/document.php:189` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=yeeaddons_dismissed_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `yeekit/document.php:187` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler dismiss_noty is [ANY-LOGGED-IN? | HIGH] with guard=yeekit_addons_nonce and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `backend/settings.php:378` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/backend/settings.php
+++ b/backend/settings.php
@@ -378 +378 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$uploaded = wp_handle_upload($file, $overrides);
```

---

```
======================================
Round Summary

Target:          pdf-for-contact-form-7
Version:         7.2.0
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      11  FalsePositives(x-verified): 1
Root Cause:      $json_content = file_get_contents($path);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
