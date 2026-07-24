# Vulnerability Scan Report — `thrive-automator` v10.6.1.1

- Generated: 2026-07-24 04:20:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6c0c1b6f3939d30687eec1b2897c08467127615f30314dabf950f56f53c1cce8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 SQLI — `inc/classes/class-tap-error-handler.php:309` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $count)]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-tap-error-handler.php
+++ b/inc/classes/class-tap-error-handler.php
@@ -309 +309 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 return $wpdb->query( $sql );
```

### 🟢 DESERIALIZE — `inc/classes/class-tap-utils.php:131` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $data)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-tap-utils.php
+++ b/inc/classes/class-tap-utils.php
@@ -131 +131 @@
+// FIX: json_decode($result) OR unserialize($result, ['allowed_classes' => false])
 $result = unserialize( $data );
```

---

```
======================================
Round Summary

Target:          thrive-automator
Version:         10.6.1.1
Finding:         sqli via wpdb->query
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      return $wpdb->query( $sql );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
