# Vulnerability Scan Report — `social-integration-for-bluesky` v2.2.1

- Generated: 2026-07-30 01:31:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5fac1a0fb218c7e826b093a6af853c2e13eb6831ae5e65f8a4581ef795eb6fa8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟢 LFI — `classes/BlueSky_Settings_Service.php:399` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/classes/BlueSky_Settings_Service.php
+++ b/classes/BlueSky_Settings_Service.php
@@ -399 +399 @@
+// FIX: use an allowlist; validate_file($include_categories) and restrict to a known base dir
 $include_categories = isset($rules['include']) && is_array($rules['include'])
```

### 🟢 LFI — `classes/BlueSky_Settings_Service.php:416` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/classes/BlueSky_Settings_Service.php
+++ b/classes/BlueSky_Settings_Service.php
@@ -416 +416 @@
+// FIX: use an allowlist; validate_file($include_categories) and restrict to a known base dir
 'include' => $include_categories,
```

### 🟢 LFI — `classes/BlueSky_Settings_Service.php:422` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/classes/BlueSky_Settings_Service.php
+++ b/classes/BlueSky_Settings_Service.php
@@ -422 +422 @@
+// FIX: use an allowlist; validate_file($include_categories) and restrict to a known base dir
 'include' => $include_categories,
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/BlueSky_Admin_Notices.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bluesky_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_notice_dismissal() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          social-integration-for-bluesky
Version:         2.2.1
Finding:         lfi via include/require
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $include_categories = isset($rules['include']) && is_array($rules['include'])
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
