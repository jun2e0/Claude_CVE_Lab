# Vulnerability Scan Report — `content-blocks-builder` v2.8.14

- Generated: 2026-08-08 05:52:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8aa93a9ba665b02cebe5a5251511f43bf3e13a603010b02380048750c9d2e170`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/library.php:401` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/library.php
+++ b/includes/library.php
@@ -401 +401 @@
+						// FIX: use an allowlist; validate_file($block_ids) and restrict to a known base dir
 						'include'      => $block_ids,
```

### 🟠 LFI — `includes/library.php:676` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/library.php
+++ b/includes/library.php
@@ -676 +676 @@
+						// FIX: use an allowlist; validate_file($variation_ids) and restrict to a known base dir
 						'include'      => $variation_ids,
```

### 🟠 LFI — `includes/library.php:939` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/library.php
+++ b/includes/library.php
@@ -939 +939 @@
+						// FIX: use an allowlist; validate_file($pattern_ids) and restrict to a known base dir
 						'include'      => $pattern_ids,
```

---

```
======================================
Round Summary

Target:          content-blocks-builder
Version:         2.8.14
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      'include'      => $block_ids,
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
