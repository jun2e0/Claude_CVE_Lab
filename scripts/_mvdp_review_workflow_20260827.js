export const meta = {
  name: 'mvdp-review-20260827',
  description: 'mVDP round: fan out 10 subagents to deep-read plugin source (engine1) targeting VDP classes, then adversarially verify each candidate statically',
  phases: [
    { title: 'Review', detail: 'one agent per plugin: grep -rn source read, VDP-class targeting' },
    { title: 'Verify', detail: 'adversarial static refutation of each flagged candidate' },
  ],
}

const ROOT = 'C:/Users/wnsgm/Desktop/Claude_CVE_Lab'
const PLUGDIR = ROOT + '/platforms/wordpress/plugins'

const TARGETS = [
  { slug: 'secure-card-gateway-for-epay-paycenter-piraeus-bank', name: 'Secure Card Gateway for ePay Paycenter (Piraeus Bank)', installs: 20 },
  { slug: 'disable-floc', name: 'Disable Topics API', installs: 300 },
  { slug: 'ultimate-integration-for-telegram', name: 'Ultimate Integration for Telegram', installs: 20 },
  { slug: 'wpbr-linepay-tw', name: 'Pay with LINE Pay', installs: 800 },
  { slug: 'convertkit-membermouse', name: 'Kit (ConvertKit) for MemberMouse', installs: 10 },
  { slug: 'omnisend-for-surecart-add-on', name: 'Omnisend for SureCart', installs: 10 },
  { slug: 'premmerce', name: 'Premmerce', installs: 500 },
  { slug: 'add-anchor-links', name: 'Add Anchor Links', installs: 1000 },
  { slug: 'codebard-help-desk', name: 'CodeBard Help Desk', installs: 10 },
  { slug: 'simple-draft-list', name: 'Draft List', installs: 60 },
]

const FINDINGS_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['slug', 'loc_read', 'entry_points', 'findings', 'five_class_coverage', 'bac_coverage', 'qualifying_shapes'],
  properties: {
    slug: { type: 'string' },
    loc_read: { type: 'integer', description: 'approx lines of PHP actually read' },
    entry_points: { type: 'string', description: 'enumerated trust boundaries: nopriv AJAX actions, admin-post(_nopriv), REST routes + permission_callback bodies, init/template_redirect hooks, public shortcodes, form handlers. Note the auth gate on each.' },
    findings: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['vuln_class', 'title', 'file', 'line', 'entry_point', 'auth_level', 'source', 'sink', 'guard', 'reachability', 'exploitability', 'vdp_qualifying', 'severity_est', 'notes'],
        properties: {
          vuln_class: { type: 'string', description: 'one of: sqli, rce, poi, ssrf, xss_reflected, xss_stored, file_upload, file_read, file_delete, lfi, path_traversal, auth_bypass, privilege_escalation, options_write, idor, bac_typeA, bac_typeB, csrf, xxe, ssti, open_redirect, info_disclosure, payment_manipulation, other' },
          title: { type: 'string' },
          file: { type: 'string', description: 'path relative to plugin dir' },
          line: { type: 'integer' },
          entry_point: { type: 'string', description: 'exact hook/route/action that reaches this' },
          auth_level: { type: 'string', description: 'unauth | subscriber | customer | contributor | author | editor | admin | unknown' },
          source: { type: 'string', description: 'the tainted input ($_GET/$_POST/$_REQUEST/php:input/Host header/REST body key)' },
          sink: { type: 'string', description: 'the dangerous call reached' },
          guard: { type: 'string', description: 'nonce? capability check? and CRITICALLY: does WP magic-quotes neutralize it (for SQLi), is it wp_safe_remote_* vs wp_remote_*/curl_* (for SSRF), is output escaped (for XSS)' },
          reachability: { type: 'string', description: 'concrete path from entry point to sink, function-by-function' },
          exploitability: { type: 'string', description: 'confirmed_by_reading | needs_dynamic | theoretical' },
          vdp_qualifying: { type: 'string', description: 'per DIAGNOSIS_PROTOCOL H-7: does this meet the Patchstack/mVDP qualifying condition? which venue (Patchstack mVDP / WPScan / Wordfence)? why or why not' },
          severity_est: { type: 'string', description: 'rough CVSS band + one-line rationale' },
          notes: { type: 'string' },
        },
      },
    },
    five_class_coverage: {
      type: 'object',
      additionalProperties: false,
      required: ['ssrf', 'sqli', 'xss', 'rce', 'file_upload'],
      properties: {
        ssrf: { type: 'string', description: 'candidates seen + what HTTP stack (safe vs unsafe/curl) + verdict' },
        sqli: { type: 'string', description: 'candidates + magic-quotes-passing context check + verdict' },
        xss: { type: 'string', description: 'unauth-reachable echo sinks + verdict' },
        rce: { type: 'string', description: 'unserialize/extract/call_user_func/dynamic include + verdict' },
        file_upload: { type: 'string', description: 'upload/sideload handlers + 4 gates + verdict' },
      },
    },
    bac_coverage: { type: 'string', description: 'Type A (login-gated low-impact) demoted count, Type B (unauth reaching sensitive sink) tracked count' },
    qualifying_shapes: { type: 'string', description: 'were any Patchstack-qualifying shapes present (credential-leaking unauth endpoint / full path+ext file op / unserialize / raw SQL assembly / core option write)? 0 is a valid, informative answer' },
  },
}

const VERDICT_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['title', 'refuted', 'confidence', 'reason', 'corrected_severity', 'dynamic_test'],
  properties: {
    title: { type: 'string' },
    refuted: { type: 'boolean', description: 'true if the candidate does NOT hold up (guard exists, magic-quotes neutralizes, unreachable, safe HTTP stack, output escaped, wrong auth assumption). Default to refuted=true when genuinely uncertain.' },
    confidence: { type: 'string', description: 'high | medium | low' },
    reason: { type: 'string', description: 'the specific code evidence that confirms or refutes — quote the guard/escape/prepare line or prove its absence' },
    corrected_severity: { type: 'string', description: 'if it survives, the corrected class + auth level + CVSS band; if refuted, "n/a"' },
    dynamic_test: { type: 'string', description: 'if it survives: the exact concrete request (method, path, params, auth) to reproduce in Docker for engine3' },
  },
}

function reviewPrompt(t) {
  const dir = PLUGDIR + '/' + t.slug
  return `You are engine1 (manual code review, the actual verdict authority) for a WordPress plugin security audit in an authorized local Docker research lab. This is an mVDP-mode round: the target is Patchstack managed-VDP-registered software, so contributor-level XSS, order/attachment IDOR, SSRF, and payment/price/order manipulation ARE in scope (they open as "Patchstack mVDP — IN").

TARGET: ${t.name}
SLUG: ${t.slug}  (active installs: ${t.installs})
SOURCE DIR (already downloaded, latest version): ${dir}

CRITICAL TOOL RULE: the plugin source is under a .gitignore'd path, so the Grep TOOL returns a FALSE "0 matches". You MUST use the Bash tool with \`grep -rn\` (or \`rg --no-ignore\`) to read source. Never trust the Grep tool here. Read actual file contents with Read/cat — do not conclude from grep counts alone.

METHOD (structured, exhaustive):
1. ENUMERATE ENTRY POINTS (trust boundaries first). grep for: add_action('wp_ajax_nopriv_ / 'wp_ajax_ , admin_post(_nopriv), register_rest_route (READ each permission_callback's BODY — a named callback that just \`return true\` is OPEN, not guarded), add_shortcode, 'init'/'template_redirect'/'admin_init' hooks, do_action, $_GET/$_POST/$_REQUEST/php://input readers, getallheaders/HTTP_HOST. For each, record the auth gate.
2. TRACE input -> sink for every entry point, function-by-function (taint crosses function boundaries — follow it).
3. HUNT these VDP classes (mVDP scope). Unconditional / highest-value: SQLi, RCE, PHP Object Injection. Conditional (confirm the condition): SSRF, XSS, file upload/read/delete, LFI/traversal, auth bypass, privilege escalation, arbitrary options update, IDOR, payment/order/price manipulation, XXE, open redirect.
   - SQLi: only real where WP magic-quotes does NOT neutralize — quote-free context (ORDER BY \$x, LIMIT \$n, = \$id, identifiers, IN(implode)), or wp_unslash/stripslashes-revived quotes, or sources not slashed (php://input, file contents, DB values). \$_SERVER['HTTP_*'] request headers ARE slashed by wp_magic_quotes — not a bypass. \$wpdb->prepare with '%s' already-quoted or concat-after-prepare can still break.
   - SSRF: real only if destination is attacker-controlled AND stack is wp_remote_*/curl_*/fsockopen (NOT wp_safe_remote_*/wp_http_validate_url). Body-only control = CWE-862 not 918. Note if the fetched body returns to caller (read-SSRF, concrete impact) vs blind. Check HTTP_HOST as a source.
   - XSS: start from UNAUTH entry points, trace backward. Stored (unauth submit -> admin view unescaped) is high value.
   - RCE: unserialize(request), extract(\$_POST), call_user_func(\$_REQUEST[cb]), dynamic include of attacker path, \$\$var. For POI, honestly assess gadget-chain availability (bundled libs?).
   - File upload: (a) unauth entry (b) who sets ext/MIME — \$_FILES name trusted? mimes overridden to allow php? (c) landing outside wp_upload_dir? (d) remote sideload with ext from Content-Disposition/URL.
   - Payment (this round has 3 payment gateways + 2 commerce integrations): callback/webhook handlers that trust amount/order-id/status from the request without signature verification; price/total recomputation trust; IPN spoofing; order-status transitions reachable unauth.
4. BAC: split Type A (login-gated + low-impact, missing nonce/cap but needs a session and no sensitive sink -> DEMOTE, do not deep-trace) vs Type B (unauth/low-priv reaching sensitive sink: data exposure, option write, email relay, account takeover -> TRACK + note chaining). If the boundary is genuinely unknown, treat as Type B (do not demote).
5. Pre-clear recurring false positives: literal/constant destinations (not SSRF), shortcode_atts fixed keys (extract is safe), maybe_unserialize on trusted option, esc_* wrapped output, nonce+cap that actually gates, prepare() used correctly.

Be honest and precise — do not inflate severity, auth requirements, or preconditions. "candidate 0" and "not looked at" are different; report coverage for all five headline classes even if 0. A surface score of 0.0 from the recon engines means "no easy candidates", NOT "safe" — you are reading the source precisely because the engines are quiet.

Return the structured object. In findings[], include ONLY real candidates worth further scrutiny (empty array is a valid, honest answer). Set exploitability to needs_dynamic for anything you cannot fully confirm by reading. Fill five_class_coverage, bac_coverage, and qualifying_shapes regardless.`
}

function verifyPrompt(f, t) {
  const dir = PLUGDIR + '/' + t.slug
  return `You are an adversarial verifier (skeptic) for a WordPress plugin security finding. Your job is to REFUTE it by reading the actual source. Default to refuted=true if you cannot prove exploitability from the code.

PLUGIN SOURCE DIR: ${dir}
Use the Bash tool with \`grep -rn\` / cat — the Grep TOOL gives false 0 matches under this .gitignore'd path.

CANDIDATE FINDING (from the first-pass reviewer — treat as a claim to disprove, not fact):
- class: ${f.vuln_class}
- title: ${f.title}
- file:line: ${f.file}:${f.line}
- entry point: ${f.entry_point}
- claimed auth level: ${f.auth_level}
- source: ${f.source}
- sink: ${f.sink}
- claimed guard status: ${f.guard}
- claimed reachability: ${f.reachability}
- vdp qualifying claim: ${f.vdp_qualifying}

REFUTE by checking, with the code open:
1. Is the entry point actually reachable at the claimed auth level? (read the permission_callback BODY, the hook, the cap check — a named callback returning true is OPEN)
2. Is there a guard the reviewer missed? nonce/capability/ownership check upstream in the call chain?
3. For SQLi: does WP magic-quotes neutralize the injection at this exact context? Is prepare() actually used? Is the value cast/sanitized (intval, sanitize_key) before the sink?
4. For SSRF: is the stack actually wp_safe_remote_* or wp_http_validate_url (=refuted for internal SSRF)? Is the destination literal/constant/home_url (=refuted)?
5. For XSS: is the output actually escaped (esc_html/esc_attr/wp_kses) or sent via wp_send_json (=refuted for raw XSS)?
6. For upload/file ops: is there a server-side extension whitelist / wp_check_filetype / path normalization that defeats control?
7. For POI: is there actually a gadget chain, or is the writer sanitizing (sanitize_key + int cast) so injection is impossible?
8. Reproduce the reachability yourself from the code — if any link is missing, it's refuted.

Return the verdict. If it survives (refuted=false), give corrected_severity and the EXACT concrete request to reproduce in Docker (method, path, params, auth state) so engine3 can confirm it.`
}

phase('Review')
const results = await pipeline(
  TARGETS,
  (t) => agent(reviewPrompt(t), { label: `review:${t.slug}`, phase: 'Review', schema: FINDINGS_SCHEMA, effort: 'high' }),
  (review, t) => {
    if (!review || !review.findings || review.findings.length === 0) {
      return { review, verdicts: [] }
    }
    // verify only findings that are plausibly real (not already self-labeled theoretical-only with no qualifying angle)
    const toVerify = review.findings
    return parallel(
      toVerify.map((f) => () =>
        agent(verifyPrompt(f, t), { label: `verify:${t.slug}:${f.vuln_class}`, phase: 'Verify', schema: VERDICT_SCHEMA, effort: 'high' })
          .then((v) => ({ finding: f, verdict: v }))
      )
    ).then((verdicts) => ({ review, verdicts: verdicts.filter(Boolean) }))
  }
)

const survivors = []
for (const r of results.filter(Boolean)) {
  if (!r.review) continue
  for (const v of (r.verdicts || [])) {
    if (v.verdict && v.verdict.refuted === false) {
      survivors.push({ slug: r.review.slug, finding: v.finding, verdict: v.verdict })
    }
  }
}

log(`Review complete. ${results.filter(Boolean).length}/${TARGETS.length} plugins reviewed. ${survivors.length} candidate(s) survived adversarial verification.`)

return {
  perPlugin: results.filter(Boolean).map((r) => ({
    slug: r.review?.slug,
    loc_read: r.review?.loc_read,
    entry_points: r.review?.entry_points,
    findings_count: r.review?.findings?.length || 0,
    findings: r.review?.findings || [],
    five_class_coverage: r.review?.five_class_coverage,
    bac_coverage: r.review?.bac_coverage,
    qualifying_shapes: r.review?.qualifying_shapes,
    verdicts: r.verdicts || [],
  })),
  survivors,
}
