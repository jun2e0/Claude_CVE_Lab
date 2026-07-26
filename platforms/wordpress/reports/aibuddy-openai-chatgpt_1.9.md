# Vulnerability Scan Report — `aibuddy-openai-chatgpt` v1.9

- Generated: 2026-07-26 11:10:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6309eb3edbd2e95f526a9586aaa6ef7efeafaa4332c48c923c592d54f40d3593`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟠 RCE — `src/Rest.php:468` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches exec with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches exec

**Suggested fix (diff):**

```diff
--- a/src/Rest.php
+++ b/src/Rest.php
@@ -468 +468 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $response ) + allowlist
 			$response = $this->ai->exec( QueryFactory::text( $params['messages'], $params ) );
```

### 🟠 RCE — `src/Rest.php:505` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches exec with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches exec

**Suggested fix (diff):**

```diff
--- a/src/Rest.php
+++ b/src/Rest.php
@@ -505 +505 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $response ) + allowlist
 			$response = $this->ai->exec( QueryFactory::message( $params['messages'], $params ) );
```

### 🟠 RCE — `src/Rest.php:533` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches exec with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches exec

**Suggested fix (diff):**

```diff
--- a/src/Rest.php
+++ b/src/Rest.php
@@ -533 +533 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $response ) + allowlist
 			$response = $this->ai->exec( QueryFactory::image( $params['prompt'], $params ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-ai-buddy-init.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ai_buddy_ajax_add_feedback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ai_buddy_ajax_add_feedback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Notice.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ai_buddy_feedback_given`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax notice_feedback_update() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          aibuddy-openai-chatgpt
Version:         1.9
Finding:         rce via exec
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      $response = $this->ai->exec( QueryFactory::text( $params['messages'], $params ) 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
