# Vulnerability Scan Report — `ml-slider-lightbox` v2.35.0

- Generated: 2026-08-04 02:19:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `eb66ba5fc9c1bf910afc1b878c01033e4a5ece807726262bdb14b37b5bd7b243`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 5 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟢 RCE — `class-ml-gallery.php:3996` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/class-ml-gallery.php
+++ b/class-ml-gallery.php
@@ -3996 +3996 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $res ) + allowlist
 $res = $archive->extract(
```

### 🟢 FILE_DELETE — `class-ml-gallery.php:4012` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/class-ml-gallery.php
+++ b/class-ml-gallery.php
@@ -4012 +4012 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink( $abs );
```

### 🟢 FILE_DELETE — `class-ml-gallery.php:4019` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/class-ml-gallery.php
+++ b/class-ml-gallery.php
@@ -4019 +4019 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink( $abs );
```

### 🟢 FILE_DELETE — `class-ml-gallery.php:4026` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/class-ml-gallery.php
+++ b/class-ml-gallery.php
@@ -4026 +4026 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink( $abs );
```

### 🟢 FILE_DELETE — `class-ml-gallery.php:4033` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/class-ml-gallery.php
+++ b/class-ml-gallery.php
@@ -4033 +4033 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink( $abs );
```

## Cross-verified false positives

### ⚫ PATH_TRAVERSAL — `class-ml-gallery.php:4012` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/class-ml-gallery.php
+++ b/class-ml-gallery.php
@@ -4012 +4012 @@
+// FIX: sanitize_file_name( basename( $abs ) ) + base-dir containment check
 @unlink( $abs );
```

### ⚫ PATH_TRAVERSAL — `class-ml-gallery.php:4019` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/class-ml-gallery.php
+++ b/class-ml-gallery.php
@@ -4019 +4019 @@
+// FIX: sanitize_file_name( basename( $abs ) ) + base-dir containment check
 @unlink( $abs );
```

### ⚫ PATH_TRAVERSAL — `class-ml-gallery.php:4026` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/class-ml-gallery.php
+++ b/class-ml-gallery.php
@@ -4026 +4026 @@
+// FIX: sanitize_file_name( basename( $abs ) ) + base-dir containment check
 @unlink( $abs );
```

### ⚫ PATH_TRAVERSAL — `class-ml-gallery.php:4033` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/class-ml-gallery.php
+++ b/class-ml-gallery.php
@@ -4033 +4033 @@
+// FIX: sanitize_file_name( basename( $abs ) ) + base-dir containment check
 @unlink( $abs );
```

### ⚫ FILE_UPLOAD — `class-ml-gallery.php:4031` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `media_handle_sideload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches media_handle_sideload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class-ml-gallery.php
+++ b/class-ml-gallery.php
@@ -4031 +4031 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             $id = media_handle_sideload( array( 'name' => $base, 'tmp_name' => $abs ), 0 );
```

---

```
======================================
Round Summary

Target:          ml-slider-lightbox
Version:         2.35.0
Finding:         rce via extract
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 5
Root Cause:      $res = $archive->extract(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
