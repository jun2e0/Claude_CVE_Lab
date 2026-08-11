# Vulnerability Scan Report — `chip-for-woocommerce` v2.0.6

- Generated: 2026-08-11 09:12:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d6449596f01c5211ac7915e70891bcc48852462679793cf7a8511b046fc6c471`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ LFI — `includes/class-chip-woocommerce-gateway.php:692` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-chip-woocommerce-gateway.php
+++ b/includes/class-chip-woocommerce-gateway.php
@@ -692 +692 @@
+			// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 			$content   = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/class-chip-woocommerce-gateway.php:771` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-chip-woocommerce-gateway.php
+++ b/includes/class-chip-woocommerce-gateway.php
@@ -771 +771 @@
+			// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 			$content = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/class-chip-woocommerce-gateway.php:3195` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-chip-woocommerce-gateway.php
+++ b/includes/class-chip-woocommerce-gateway.php
@@ -3195 +3195 @@
+			// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 			$content   = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          chip-for-woocommerce
Version:         2.0.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
