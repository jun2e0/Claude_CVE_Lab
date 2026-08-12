# Vulnerability Scan Report — `mega-elements-addons-for-elementor` v1.3.4

- Generated: 2026-08-12 01:56:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5f80c61a43c1d68291f94c88f30fc2ef4e5e92cd7b6ea063ee1139ae304c8be4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/meafe-helpers.php:506` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:meafe_products_tab_content`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler meafe_products_tab_content() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/widgets/meafe-product-cat-grid/product-cat-grid.php:499` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=thumbnail_id)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/meafe-helpers.php:346` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/meafe-helpers.php
+++ b/includes/meafe-helpers.php
@@ -346 +346 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		$data 			= json_decode(file_get_contents('php://input'), true);
```

---

```
======================================
Round Summary

Target:          mega-elements-addons-for-elementor
Version:         1.3.4
Finding:         broken_access_control via unauth-ajax:meafe_products_tab_content
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      meafe_products_tab_content -> meafe_products_tab_content()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
