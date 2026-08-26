export const meta = {
  name: 'mvdp-deepread-93455',
  description: 'mVDP round: deep source review of 10 Patchstack-mVDP targets + adversarial static verify',
  phases: [
    { title: 'DeepRead', detail: 'one subagent per target, grep-based VDP-class source review' },
    { title: 'Verify', detail: 'adversarial skeptic per candidate, tries to refute from code' },
  ],
}

const TARGETS = args

const CAND_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['slug', 'version', 'candidates', 'classes_reviewed', 'notes'],
  properties: {
    slug: { type: 'string' },
    version: { type: 'string' },
    candidates: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['title', 'vuln_class', 'file', 'line', 'entry_point', 'auth_required', 'nonce_csrf', 'sink', 'tainted_param', 'why_exploitable', 'dynamic_test', 'confidence'],
        properties: {
          title: { type: 'string' },
          vuln_class: { type: 'string', description: 'sqli|rce|poi|ssrf|xss_stored|xss_reflected|file_upload|file_download_lfi|missing_authz_bac|csrf|biz_logic_payment|other' },
          file: { type: 'string' },
          line: { type: 'integer' },
          entry_point: { type: 'string', description: 'ajax action / rest route / admin_post / shortcode / block render / form handler' },
          auth_required: { type: 'string', description: 'unauth|subscriber|contributor|author|editor|admin' },
          nonce_csrf: { type: 'string', description: 'none|present-but-bypassable|enforced' },
          sink: { type: 'string' },
          tainted_param: { type: 'string' },
          why_exploitable: { type: 'string' },
          dynamic_test: { type: 'string', description: 'concrete request/params to reproduce in local Docker WP' },
          confidence: { type: 'string', description: 'high|medium|low' },
        },
      },
    },
    classes_reviewed: {
      type: 'object',
      additionalProperties: false,
      required: ['sqli', 'rce', 'poi', 'ssrf', 'xss', 'file_upload', 'file_download_lfi', 'missing_authz_bac', 'csrf', 'biz_logic'],
      properties: {
        sqli: { type: 'string' },
        rce: { type: 'string' },
        poi: { type: 'string' },
        ssrf: { type: 'string' },
        xss: { type: 'string' },
        file_upload: { type: 'string' },
        file_download_lfi: { type: 'string' },
        missing_authz_bac: { type: 'string' },
        csrf: { type: 'string' },
        biz_logic: { type: 'string' },
      },
    },
    notes: { type: 'string' },
  },
}

const VERDICT_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['verdict', 'reason', 'corrected_auth', 'corrected_class', 'exploitability'],
  properties: {
    verdict: { type: 'string', description: 'real|refuted|uncertain' },
    reason: { type: 'string' },
    corrected_auth: { type: 'string', description: 'actual auth boundary after reading the code path' },
    corrected_class: { type: 'string' },
    exploitability: { type: 'string', description: 'what an attacker actually achieves; note any guard/sanitizer/capability/nonce found' },
  },
}

function readPrompt(t) {
  return `You are a WordPress security researcher doing a DEEP MANUAL SOURCE REVIEW of ONE target for a Patchstack managed-VDP round. Be exhaustive and precise. Your final output is data (a JSON object), not prose to a human.

TARGET: ${t.slug} v${t.version} (${t.kind})
SOURCE ON DISK: ${t.path}   (absolute repo root: C:/Users/wnsgm/Desktop/Claude_CVE_Lab, use forward slashes with Bash tool)
Auto-scan report (engine hints): ${t.report}
Engine surface hint: ${t.hint}

CRITICAL TOOLING RULE: the source tree is .gitignored, so the Grep TOOL returns FALSE "0 matches". You MUST use the Bash tool with 'grep -rn' (or 'rg --no-ignore -n') for ALL source searches. Read files with the Read tool by absolute path.

METHOD (do all of it):
1. Map the attack surface with grep: add_action('wp_ajax_', add_action('wp_ajax_nopriv_', register_rest_route, admin_post, admin-ajax handlers, shortcodes (add_shortcode), block render_callback, save_post/init hooks, form handlers ($_POST/$_GET/$_REQUEST/php://input, file_get_contents('php://input'), $_FILES). List every entrypoint and the capability/nonce check (or absence) guarding it.
2. For each entrypoint, trace tainted input to sinks. Hunt these VDP classes (Patchstack mVDP accepts contributor-level XSS, IDOR/order/attachment, SSRF, price/order/payment manipulation IN ADDITION to standard SQLi/RCE/POI):
   - SQLi: $wpdb->query/get_results/get_var/prepare-misuse, string-concatenated SQL, unescaped ORDER BY / meta_key / table names.
   - RCE / command injection: call_user_func, eval, system/exec/passthru/popen, include/require of attacker-influenced path, unserialize of attacker data (PHP Object Injection), add_query_arg into wp_remote, create_function, preg_replace /e, dynamic function names.
   - SSRF: wp_remote_get/post, curl_init/curl_exec, fsockopen, file_get_contents('http...') with attacker URL.
   - Stored/Reflected XSS: echo/print of $_REQUEST or DB value without esc_*, especially low-privilege reachable (contributor/author) or unauth. Note the required privilege precisely.
   - Arbitrary file upload / download / LFI / path traversal: move_uploaded_file, file_put_contents, fopen, unlink, readfile, wp_handle_upload without type checks, ../ traversal in a path param.
   - Missing authorization (BAC): state-changing or data-reading handler with NO current_user_can / NO nonce / wp_ajax_nopriv, or capability check weaker than the action. Distinguish B-type (unauth/low-priv reaching sensitive sink = HIGH) from A-type (login-gated low-impact).
   - CSRF: state-change with no nonce/referer check.
   - Business logic (WooCommerce ones): price/total/quantity/order-status/coupon manipulation, payment completion bypass, order/attachment IDOR.
3. For EACH real candidate, determine the PRECISE auth boundary by reading the actual code (do not guess), the exact sink line, the tainted param, why it is exploitable, and a concrete dynamic test (request + params) reproducible on a local Docker WP.
4. Do NOT invent findings. If a class has no candidate, say so in classes_reviewed with a one-line reason ("reviewed X handlers, all nonce+cap gated"). "candidate 0" and "not reviewed" are different — review every class.
5. Be skeptical of your own candidates: only mark confidence 'high' when you have read the guard (or confirmed its absence) end-to-end.

Return the JSON per the schema. Every classes_reviewed field must be filled with what you actually checked.`
}

phase('DeepRead')

const results = await pipeline(
  TARGETS,
  (t) => agent(readPrompt(t), { label: `read:${t.slug}`, phase: 'DeepRead', schema: CAND_SCHEMA, effort: 'high' }),
  (res, t) => {
    if (!res || !res.candidates || res.candidates.length === 0) return { target: t, review: res, verified: [] }
    const toVerify = res.candidates.filter(c => c.confidence === 'high' || c.confidence === 'medium')
    if (toVerify.length === 0) return { target: t, review: res, verified: [] }
    return parallel(toVerify.map(c => () =>
      agent(`You are an adversarial verifier. A source reviewer claims the following vulnerability in ${t.slug} v${t.version} (source at ${t.path}, repo root C:/Users/wnsgm/Desktop/Claude_CVE_Lab). Your job is to REFUTE it by reading the actual code path. Default to 'refuted' or 'uncertain' unless the code clearly supports the claim.

CLAIM:
- title: ${c.title}
- class: ${c.vuln_class}
- file:line: ${c.file}:${c.line}
- entry_point: ${c.entry_point}
- auth_required: ${c.auth_required}
- nonce/csrf: ${c.nonce_csrf}
- sink: ${c.sink}
- tainted_param: ${c.tainted_param}
- why: ${c.why_exploitable}

TOOLING: source is .gitignored — use the Bash tool 'grep -rn' (NOT the Grep tool, it returns false 0-matches) and Read by absolute path. Trace the ENTIRE path: registration hook -> capability check -> nonce check -> sanitizer -> sink. Verify (a) the entrypoint is really reachable at the claimed privilege, (b) there is really no effective guard/sanitizer, (c) the sink is really dangerous with the tainted param. Report the corrected auth boundary and what an attacker actually achieves.`,
        { label: `verify:${t.slug}:${c.vuln_class}`, phase: 'Verify', schema: VERDICT_SCHEMA, effort: 'high' })
        .then(v => ({ candidate: c, verdict: v }))
    )).then(vs => ({ target: t, review: res, verified: vs.filter(Boolean) }))
  }
)

// Summarize for the main loop
const out = results.filter(Boolean).map(r => ({
  slug: r.target.slug,
  version: r.target.version,
  n_candidates: r.review ? (r.review.candidates || []).length : 0,
  classes_reviewed: r.review ? r.review.classes_reviewed : null,
  notes: r.review ? r.review.notes : 'NULL REVIEW (agent died)',
  candidates: (r.review ? r.review.candidates : []) || [],
  verified: r.verified.map(v => ({
    title: v.candidate.title,
    class: v.candidate.vuln_class,
    file: v.candidate.file,
    line: v.candidate.line,
    auth: v.candidate.auth_required,
    confidence: v.candidate.confidence,
    verdict: v.verdict ? v.verdict.verdict : 'NO_VERDICT',
    corrected_auth: v.verdict ? v.verdict.corrected_auth : '',
    exploitability: v.verdict ? v.verdict.exploitability : '',
    reason: v.verdict ? v.verdict.reason : '',
  })),
}))

const survivors = out.flatMap(o => o.verified.filter(v => v.verdict === 'real').map(v => ({ slug: o.slug, ...v })))
log(`DeepRead done: ${out.length} targets, ${out.reduce((a, o) => a + o.n_candidates, 0)} raw candidates, ${survivors.length} survived adversarial verify`)

return { targets: out, survivors }
