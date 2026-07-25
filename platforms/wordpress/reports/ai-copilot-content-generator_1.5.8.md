# Vulnerability Scan Report — `ai-copilot-content-generator` v1.5.8

- Generated: 2026-07-25 15:16:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3edeafe06ef1c112c9b3538187f62ad25415d3968a2d5ec28bc86e2b9c616cb5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 LFI — `modules/insights/models/pricing.php:764` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/modules/insights/models/pricing.php
+++ b/modules/insights/models/pricing.php
@@ -764 +764 @@
+// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 $json = file_get_contents($tmp, false, null, 0, self::MAX_SNAPSHOT_BYTES + 1);
```

## Cross-verified false positives

### ⚫ LFI — `modules/workflow/blocks/triggers/sy_webhook.php:135` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/modules/workflow/blocks/triggers/sy_webhook.php
+++ b/modules/workflow/blocks/triggers/sy_webhook.php
@@ -135 +135 @@
+				// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 				$raw = file_get_contents('php://input');
```

### ⚫ XSS — `modules/mcp/mod.php:1227` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/mcp/mod.php
+++ b/modules/mcp/mod.php
@@ -1227 +1227 @@
+			// FIX: esc_html( $scope )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div class="scope"><strong>' . esc_html__( 'Requested scope:', 'ai-copilot-content-generator' ) . '</strong> ' . esc_html( $scope ) . '</div>';
```

---

```
======================================
Round Summary

Target:          ai-copilot-content-generator
Version:         1.5.8
Finding:         lfi via file_get_contents
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      $json = file_get_contents($tmp, false, null, 0, self::MAX_SNAPSHOT_BYTES + 1);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
