# Vulnerability Scan Report — `redirect-url-to-post` v0.25.0

- Generated: 2026-08-04 00:52:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `41cd3a8542317a6019240bdfb872bfe2069e2af64407086251acf22f27885f75`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `redirect-url-to-post.php:695` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/redirect-url-to-post.php
+++ b/redirect-url-to-post.php
@@ -695 +695 @@
+          // FIX: use an allowlist; validate_file($this) and restrict to a known base dir
           $this->args_filter['post__in'] = array_map( 'intval', array_map( 'trim', explode( ',', $_GET['include'] ) ) );
```

---

```
======================================
Round Summary

Target:          redirect-url-to-post
Version:         0.25.0
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $this->args_filter['post__in'] = array_map( 'intval', array_map( 'trim', explode
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
