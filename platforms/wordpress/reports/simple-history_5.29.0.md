# Vulnerability Scan Report — `simple-history` v5.29.0

- Generated: 2026-07-24 17:23:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5cfdd801e1c121ded8bcec2c5b0a7d4e50d22f4bcd37b3bbf20576f74a1a5beb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 DESERIALIZE — `loggers/class-plugin-redirection-logger.php:376` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/loggers/class-plugin-redirection-logger.php
+++ b/loggers/class-plugin-redirection-logger.php
@@ -376 +376 @@
+// FIX: json_decode($context['prev_target']) OR unserialize($context['prev_target'], ['allowed_classes' => false])
 $context['prev_target']     = maybe_unserialize( $redirection_item->get_action_data() );
```

### 🟣 BROKEN_ACCESS_CONTROL — `loggers/class-plugin-logger.php:239` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:toggle-auto-updates`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax handle_auto_update_change() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `loggers/class-post-logger.php:301` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/loggers/class-post-logger.php
+++ b/loggers/class-post-logger.php
@@ -301 +301 @@
+		// FIX: use an allowlist; validate_file($raw_post_data) and restrict to a known base dir
 		$raw_post_data = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          simple-history
Version:         5.29.0
Finding:         deserialize via maybe_unserialize
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $context['prev_target']     = maybe_unserialize( $redirection_item->get_action_d
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
