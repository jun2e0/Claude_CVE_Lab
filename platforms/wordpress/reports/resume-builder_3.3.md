# Vulnerability Scan Report — `resume-builder` v3.3

- Generated: 2026-08-05 10:22:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `724e0f64cf324954b286d8889c3f4c38ed29034a6db3966c7bc2cd796932d905`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 4 |

## Findings (candidates / confirmed)

### 🔶 PHP_OBJECT_INJECTION — `includes/class.resume-builder-core.php:66` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_resume_settings, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class.resume-builder-core.php:41` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler duplicate_resume is [ANY-LOGGED-IN? | HIGH] with guard=rb_edit_resumes and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class.resume-builder-core.php:79` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler delete_resume is [ANY-LOGGED-IN? | HIGH] with guard=rb_edit_resumes and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class.resume-builder-core.php:107` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler save_resume is [ANY-LOGGED-IN? | HIGH] with guard=rb_edit_resumes and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          resume-builder
Version:         3.3
Finding:         php_object_injection via WRITER
Status:          axis_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      add_post_meta( $new_resume_id, '_resume_settings', $old_resume_meta );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
