# Vulnerability Scan Report — `jvm-rich-text-icons` v1.8.1

- Generated: 2026-07-28 08:25:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9451441ccb53a3243922ca3e4c7e22d4b149d3188e87ee7f7940d88494f289f1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 LFI — `src/settings.php:271` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/settings.php
+++ b/src/settings.php
@@ -271 +271 @@
+// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 $raw = @file_get_contents($file_path);
```

### 🔵 LFI — `src/settings.php:155` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/settings.php
+++ b/src/settings.php
@@ -155 +155 @@
+                    // FIX: use an allowlist; validate_file($svg_content) and restrict to a known base dir
                     $svg_content = file_get_contents($base.$new_file_name);
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/init.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:jvm_richtext_dismiss_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_review_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `src/settings.php:151` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 3 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/settings.php
+++ b/src/settings.php
@@ -151 +151 @@
+                // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                 if (move_uploaded_file($_FILES['file']['tmp_name'], $base.$new_file_name)) {
```

### ⚫ PATH_TRAVERSAL — `src/settings.php:168` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches unlink, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/settings.php
+++ b/src/settings.php
@@ -168 +168 @@
+                        // FIX: sanitize_file_name( basename( $base ) ) + base-dir containment check
                         @unlink( $base . $new_file_name );
```

### ⚫ PATH_TRAVERSAL — `src/settings.php:174` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches file_put_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/settings.php
+++ b/src/settings.php
@@ -174 +174 @@
+                        // FIX: sanitize_file_name( basename( $base ) ) + base-dir containment check
                         file_put_contents( $base . $new_file_name, $sanitize_result );
```

---

```
======================================
Round Summary

Target:          jvm-rich-text-icons
Version:         1.8.1
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 3
Root Cause:      $raw = @file_get_contents($file_path);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
