# Vulnerability Scan Report — `defender-security` v6.0.1

- Generated: 2026-07-24 12:26:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `296d45b3bc594877d94cc6b3c14cc563b4492faa98afc83728497d37bb6995f7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `src/controller/class-webauthn.php:57` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:defender_webauthn_remove_authenticator`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax remove_authenticator() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `extra/hub-connector/inc/class-remote.php:86` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/extra/hub-connector/inc/class-remote.php
+++ b/extra/hub-connector/inc/class-remote.php
@@ -86 +86 @@
+		// FIX: use an allowlist; validate_file($raw_json) and restrict to a known base dir
 		$raw_json = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          defender-security
Version:         6.0.1
Finding:         broken_access_control via authed-ajax:defender_webauthn_remove_authenticator
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_defender_webauthn_remove_authenticator -> remove_authenticator()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
