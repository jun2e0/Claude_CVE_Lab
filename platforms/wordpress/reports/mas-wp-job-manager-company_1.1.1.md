# Vulnerability Scan Report — `mas-wp-job-manager-company` v1.1.1

- Generated: 2026-08-19 14:47:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a585e2df8948acf2b229512b2af4e036f5b805b60d1b92aaa2d6df6b60247e7e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🔶 RCE — `includes/class-mas-wp-job-manager-company-forms.php:39` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from SLASHED-REQUEST in load_form_class - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `includes/class-mas-wp-job-manager-company-forms.php:51` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from SLASHED-REQUEST in load_form_class - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          mas-wp-job-manager-company
Version:         1.1.1
Finding:         rce via callable injection
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      return call_user_func( array( $form_class, 'instance' ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
