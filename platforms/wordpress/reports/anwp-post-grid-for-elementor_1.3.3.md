# Vulnerability Scan Report — `anwp-post-grid-for-elementor` v1.3.3

- Generated: 2026-07-23 10:45:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dcd0bd1c961f414e31fbd9169cf4f483eeb34076a9b2e8c6368a9df16a323207`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 4 |

## Findings (candidates / confirmed)

### ⚪ LFI — `includes/class-anwp-post-grid-elements.php:522` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-anwp-post-grid-elements.php
+++ b/includes/class-anwp-post-grid-elements.php
@@ -522 +522 @@
+			// FIX: use an allowlist; validate_file($data_initial) and restrict to a known base dir
 			'include'                => $data_initial,
```

### ⚪ LFI — `includes/class-anwp-post-grid-elements.php:559` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-anwp-post-grid-elements.php
+++ b/includes/class-anwp-post-grid-elements.php
@@ -559 +559 @@
+			// FIX: use an allowlist; validate_file($data_initial) and restrict to a known base dir
 			'include'                => $data_initial,
```

### ⚪ LFI — `includes/class-anwp-post-grid-elements.php:597` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-anwp-post-grid-elements.php
+++ b/includes/class-anwp-post-grid-elements.php
@@ -597 +597 @@
+				// FIX: use an allowlist; validate_file($data_initial) and restrict to a known base dir
 				'include'        => $data_initial,
```

### ⚪ LFI — `includes/class-anwp-post-grid-elements.php:634` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-anwp-post-grid-elements.php
+++ b/includes/class-anwp-post-grid-elements.php
@@ -634 +634 @@
+			// FIX: use an allowlist; validate_file($data_initial) and restrict to a known base dir
 			'include'             => $data_initial,
```

---

```
======================================
Round Summary

Target:          anwp-post-grid-for-elementor
Version:         1.3.3
Finding:         lfi via include/require
Status:          needs_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      'include'                => $data_initial,
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
