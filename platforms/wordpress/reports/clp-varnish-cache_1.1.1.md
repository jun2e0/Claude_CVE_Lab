# Vulnerability Scan Report — `clp-varnish-cache` v1.1.1

- Generated: 2026-07-24 05:39:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `434fd724b5797e429d27b6a25ab48a64b15a38dd344d517f9cc9d2d860e31fca`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `class.varnish-cache-manager.php:49` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/class.varnish-cache-manager.php
+++ b/class.varnish-cache-manager.php
@@ -49 +49 @@
+                // FIX: use an allowlist; validate_file($cache_settings) and restrict to a known base dir
                 $cache_settings = @json_decode(file_get_contents($settings_file), true);
```

### 🟠 PATH_TRAVERSAL — `class.varnish-cache-manager.php:61` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/class.varnish-cache-manager.php
+++ b/class.varnish-cache-manager.php
@@ -61 +61 @@
+        // FIX: sanitize_file_name( basename( $settings_file ) ) + base-dir containment check
         file_put_contents($settings_file, $settings);
```

---

```
======================================
Round Summary

Target:          clp-varnish-cache
Version:         1.1.1
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $cache_settings = @json_decode(file_get_contents($settings_file), true);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
