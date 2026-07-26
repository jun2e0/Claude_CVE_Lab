# Vulnerability Scan Report — `imageseo` v3.2.11

- Generated: 2026-07-26 13:19:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1601306f28c4286147f0616b49a58eddf365eda60c43db8e812cc7c63ca56e83`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟢 OPEN_REDIRECT — `src/Actions/Admin/GenerateImage.php:45` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/Actions/Admin/GenerateImage.php
+++ b/src/Actions/Admin/GenerateImage.php
@@ -45 +45 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirectUrl, home_url() ) )
 wp_redirect($redirectUrl);
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `src/Actions/Admin/GenerateImage.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/Actions/Admin/GenerateImage.php
+++ b/src/Actions/Admin/GenerateImage.php
@@ -50 +50 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirectUrl, home_url() ) )
 wp_redirect($redirectUrl);
```

### ⚫ OPEN_REDIRECT — `src/Actions/Admin/GenerateImage.php:55` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/Actions/Admin/GenerateImage.php
+++ b/src/Actions/Admin/GenerateImage.php
@@ -55 +55 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirectUrl, home_url() ) )
 wp_redirect($redirectUrl);
```

### ⚫ OPEN_REDIRECT — `src/Actions/Admin/GenerateImage.php:67` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/Actions/Admin/GenerateImage.php
+++ b/src/Actions/Admin/GenerateImage.php
@@ -67 +67 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirectUrl, home_url() ) )
 wp_redirect($redirectUrl);
```

---

```
======================================
Round Summary

Target:          imageseo
Version:         3.2.11
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      wp_redirect($redirectUrl);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
