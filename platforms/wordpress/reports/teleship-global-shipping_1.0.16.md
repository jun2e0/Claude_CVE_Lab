# Vulnerability Scan Report — `teleship-global-shipping` v1.0.16

- Generated: 2026-07-30 01:17:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dd0beb295740af143440b7070293ec0a40a95207c2738578cf29d92f96633cbf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/class-teleship-rest-api.php:437` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/class-teleship-rest-api.php
+++ b/includes/class-teleship-rest-api.php
@@ -437 +437 @@
+            // FIX: use an allowlist; validate_file($args['include']) and restrict to a known base dir
             $args['include'] = array_map('absint', $product_ids);
```

### 🟠 HEADER_INJECTION — `includes/class-teleship-rest-api.php:494` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/class-teleship-rest-api.php
+++ b/includes/class-teleship-rest-api.php
@@ -494 +494 @@
+        // FIX: strip CR/LF and sanitize before header( $response )
         $response->header('X-WP-TotalPages', ceil($total_count / $per_page));
```

### 🟠 LFI — `includes/class-teleship-rest-api.php:620` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/class-teleship-rest-api.php
+++ b/includes/class-teleship-rest-api.php
@@ -620 +620 @@
+            // FIX: use an allowlist; validate_file($args['include']) and restrict to a known base dir
             $args['include'] = array_map('absint', $product_ids);
```

---

```
======================================
Round Summary

Target:          teleship-global-shipping
Version:         1.0.16
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $args['include'] = array_map('absint', $product_ids);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
