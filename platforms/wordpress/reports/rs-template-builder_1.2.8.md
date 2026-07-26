# Vulnerability Scan Report — `rs-template-builder` v1.2.8

- Generated: 2026-07-26 06:44:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1c8c9686147a399d74dea1507930787153bdbf79e6cf41881096df627af5b1bc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 LFI — `includes/classes/class-rest-api.php:71` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-rest-api.php
+++ b/includes/classes/class-rest-api.php
@@ -71 +71 @@
+// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 $include  = $validated[ 'include' ];
```

### 🟢 LFI — `includes/classes/class-rest-api.php:119` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-rest-api.php
+++ b/includes/classes/class-rest-api.php
@@ -119 +119 @@
+// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 $this->save_post_meta( $post_id, '_rstb_include', $include );
```

---

```
======================================
Round Summary

Target:          rs-template-builder
Version:         1.2.8
Finding:         lfi via include/require
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $include  = $validated[ 'include' ];
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
