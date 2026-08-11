# Vulnerability Scan Report — `wpterm` v1.3

- Generated: 2026-08-11 00:24:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7029a95500de6c66eeeb189edc01284a2af884805172bad046a5736b8ebdd3a0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 5 |

## Findings (candidates / confirmed)

### 🔶 RCE — `wpterm.php:973` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `shell command`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:CRITICAL
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: shell command (CRITICAL) reached from SLASHED-REQUEST in run_command - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `wpterm.php:977` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `shell command`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:CRITICAL
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: shell command (CRITICAL) reached from SLASHED-REQUEST in run_command - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `wpterm.php:983` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `shell command`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:CRITICAL
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: shell command (CRITICAL) reached from SLASHED-REQUEST in run_command - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `wpterm.php:988` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `shell command`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:CRITICAL
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: shell command (CRITICAL) reached from SLASHED-REQUEST in run_command - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `wpterm.php:996` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `shell command`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:CRITICAL
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: shell command (CRITICAL) reached from SLASHED-REQUEST in run_command - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wpterm
Version:         1.3
Finding:         rce via shell command
Status:          axis_review
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      $res = shell_exec( $command );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
