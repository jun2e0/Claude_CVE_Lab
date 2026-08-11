# Vulnerability Scan Report — `inazo-flamingo-automatically-delete-old-messages` v1.2

- Generated: 2026-08-11 05:56:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4f74b0f7a76220513e844c64998a34d15bb90a668a0f3e067a5bf9b60ea2e1f3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 4 |

## Findings (candidates / confirmed)

### 🔶 XSS — `view/add.php:20` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=inazo_flamingo_auto_trash_contact_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/add.php:26` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=inazo_flamingo_auto_trash_inbound_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/add.php:32` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=inazo_flamingo_auto_trash_outbound_days)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/add.php:38` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=inazo_flamingo_auto_trash_spam_days)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          inazo-flamingo-automatically-delete-old-messages
Version:         1.2
Finding:         xss via echo
Status:          axis_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      <input type="text" name="days_contact" value="<?php echo get_option('inazo_flami
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
