# Vulnerability Scan Report — `dpo-group-for-woocommerce` v1.3.1

- Generated: 2026-08-18 10:51:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1af1455347c4b160819c20476e5e4ebaaa9c72cc1b40cec0ae49c7d534a369d8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XXE — `classes/dpo.class.php:179` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `SimpleXMLElement`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches SimpleXMLElement with no sanitizer/guard on the path. Dataflow: XXE candidate via dataflow [multi-hop]: taint reaches SimpleXMLElement

**Suggested fix (diff):**

```diff
--- a/classes/dpo.class.php
+++ b/classes/dpo.class.php
@@ -179 +179 @@
+				// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 				$data = new SimpleXMLElement( $pushData );
```

### 🔶 PHP_OBJECT_INJECTION — `gateway-direct-pay-online.php:225` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=service_type, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `classes/dpo.class.php:176` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/dpo.class.php
+++ b/classes/dpo.class.php
@@ -176 +176 @@
+		// FIX: use an allowlist; validate_file($pushData) and restrict to a known base dir
 		$pushData = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          dpo-group-for-woocommerce
Version:         1.3.1
Finding:         xxe via SimpleXMLElement
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $data = new SimpleXMLElement( $pushData );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
