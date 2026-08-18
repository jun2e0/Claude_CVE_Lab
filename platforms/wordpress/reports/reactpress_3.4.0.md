# Vulnerability Scan Report — `reactpress` v3.4.0

- Generated: 2026-08-18 07:12:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5ed83ae845fbedab4b6cd63bbfc81cf651cfc513de3a1834e3385e49ba573ef9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🟠 SSRF — `admin/Controller.php:201` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/admin/Controller.php
+++ b/admin/Controller.php
@@ -201 +201 @@
+    // FIX: wp_http_validate_url( $resp ) + host allowlist before the request
     $resp = wp_remote_get($permalink, ['timeout' => 1000, 'cookies' => $_COOKIE]);
```

### 🟠 XXE — `admin/Controller.php:208` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches DOMDocument_load with no sanitizer/guard on the path. Dataflow: XXE candidate via dataflow [multi-hop]: taint reaches DOMDocument_load

**Suggested fix (diff):**

```diff
--- a/admin/Controller.php
+++ b/admin/Controller.php
@@ -208 +208 @@
+	    // FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 	    $dom->loadHTML(wp_remote_retrieve_body($resp));
```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/Admin.php:209` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler repr_handle_admin_ajax_request is [NO-GUARD | HIGH] with guard=wp_ajax_repr_admin_ajax_request and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          reactpress
Version:         3.4.0
Finding:         ssrf via wp_remote
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $resp = wp_remote_get($permalink, ['timeout' => 1000, 'cookies' => $_COOKIE]);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
