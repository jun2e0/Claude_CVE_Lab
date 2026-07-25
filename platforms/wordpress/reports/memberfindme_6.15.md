# Vulnerability Scan Report — `memberfindme` v6.15

- Generated: 2026-07-25 03:00:50Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `52dd46f3dc4633a01df4f3959a34e4903ecc35de5304cd99159d8ce047732f6b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 SSRF — `memberfindme.php:54` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [interprocedural (param $param)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/memberfindme.php
+++ b/memberfindme.php
@@ -54 +54 @@
+		// FIX: wp_http_validate_url( $rsp ) + host allowlist before the request
 		$rsp=wp_remote_get($con.'://api.membershipworks.com/'.$fn.'?'.implode('&',$q),$args);
```

---

```
======================================
Round Summary

Target:          memberfindme
Version:         6.15
Finding:         ssrf via wp_remote
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $rsp=wp_remote_get($con.'://api.membershipworks.com/'.$fn.'?'.implode('&',$q),$a
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
