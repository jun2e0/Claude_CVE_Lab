export const meta = {
  name: 'vdp-fanout-read',
  description: 'VDP-mode fan-out: read each plugin source for unauth-reachable VDP-class vulns, then adversarially verify each candidate',
  phases: [
    { title: 'Read', detail: 'one subagent per plugin: grep -rn source audit for VDP classes' },
    { title: 'Verify', detail: 'adversarial re-read of each candidate before dynamic verification' },
  ],
}

// args = [{slug, version, path, surface}]
const PLUGINS = args

const FINDINGS_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    slug: { type: 'string' },
    files_reviewed: { type: 'integer' },
    candidates: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        properties: {
          vuln_class: { type: 'string', description: 'SQLi|RCE|POI|SSRF|XSS-stored|XSS-reflected|file-upload|file-download|file-delete|LFI|path-traversal|privesc|options-write|unauth-data-exposure|email-relay|account-takeover|auth-bypass|CSRF|other' },
          title: { type: 'string' },
          file: { type: 'string' },
          line: { type: 'integer' },
          entry_point: { type: 'string', description: 'e.g. wp_ajax_nopriv_x / wp_ajax_x / REST route / shortcode / init form handler / admin_post' },
          auth_required: { type: 'string', enum: ['none', 'subscriber', 'contributor', 'author', 'editor', 'admin', 'unknown'] },
          nonce_checked: { type: 'boolean' },
          cap_checked: { type: 'boolean' },
          sink: { type: 'string' },
          tainted_input: { type: 'string' },
          data_flow: { type: 'string' },
          bac_type: { type: 'string', enum: ['A', 'B', 'n/a'] },
          vdp_eligible: { type: 'boolean' },
          confidence: { type: 'string', enum: ['high', 'medium', 'low'] },
          notes: { type: 'string' },
        },
        required: ['vuln_class', 'title', 'file', 'line', 'entry_point', 'auth_required', 'nonce_checked', 'cap_checked', 'sink', 'bac_type', 'confidence'],
      },
    },
    sweep_summary: { type: 'string' },
  },
  required: ['slug', 'candidates', 'sweep_summary'],
}

const VERDICT_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    is_real: { type: 'boolean' },
    reachable_unauth: { type: 'boolean' },
    sink_reached: { type: 'boolean' },
    corrected_auth: { type: 'string' },
    refutation: { type: 'string' },
    severity_guess: { type: 'string' },
    recommend_dynamic: { type: 'boolean' },
  },
  required: ['is_real', 'reachable_unauth', 'sink_reached', 'refutation', 'recommend_dynamic'],
}

function readPrompt(p) {
  return `You are engine-1 (manual code review) for a WordPress plugin security audit in an AUTHORIZED local research lab. Your ONLY job: read the source of ONE plugin and find real, unauthenticated- or low-privilege-reachable vulnerabilities.

TARGET: plugin "${p.slug}" version ${p.version}
SOURCE PATH (absolute): ${p.path}

CRITICAL TOOLING RULE: the Grep tool is blinded by .gitignore for this path (plugins/ is gitignored) and will falsely report 0 matches. You MUST use the Bash tool with \`grep -rn\` or \`rg --no-ignore -n\` for ALL source searching. Use Read to read specific files/regions once grep points you there.

METHOD (do all of it):
1. Map the attack surface. grep for registration of entry points:
   - AJAX:    grep -rn "add_action( *['\\"]wp_ajax" ${p.path}   (note _nopriv_ = UNAUTHENTICATED)
   - REST:    grep -rn "register_rest_route" ${p.path}   (check the permission_callback! __return_true or missing = unauth)
   - shortcodes: grep -rn "add_shortcode" ${p.path}
   - form handlers: grep -rn "admin_post\\|admin_post_nopriv\\|template_redirect\\|init\\b" ${p.path}
   - direct file entry: files that use $_GET/$_POST at top level, or process uploads.
2. For each entry point, determine the AUTH GATE precisely by reading the handler:
   - Is there a nonce check (check_ajax_referer / wp_verify_nonce)? Where is that nonce MINTED — if it is printed on a page any visitor can load, the "nonce gate" is not a real gate.
   - Is there a capability check (current_user_can) or is_user_logged_in()?
   - _nopriv_ actions and REST routes with permission_callback => __return_true (or none) are UNAUTHENTICATED.
3. Trace tainted input ($_GET/$_POST/$_REQUEST/$_FILES/php://input/$_SERVER headers) to a dangerous SINK:
   - SQLi: \$wpdb->query/get_results/get_var/prepare-misuse with concatenated input (grep -rn "\\$wpdb->" ${p.path})
   - RCE: eval, call_user_func, create_function, system, exec, popen, include/require of user path, unserialize (POI)
   - SSRF: wp_remote_get/post, curl_*, fsockopen, file_get_contents on a user-controlled URL
   - XSS: echo/print of input without esc_html/esc_attr (stored = saved then rendered)
   - file: move_uploaded_file / fwrite / file_put_contents / unlink / fopen with user-controlled path or extension; download via readfile/fpassthru
   - path traversal / LFI: user input in a file path (../)
   - privesc: update_user_meta wp_capabilities, wp_update_user role, add_role
   - options write: update_option / update_user_meta with user-controlled key AND value
   - unauth data exposure: returning private post meta / user data / settings to unauthenticated callers
   - email relay: wp_mail with attacker-controlled recipient/body
   - object injection: unserialize() / maybe_unserialize() on request data
4. Classify BAC: Type A = login-gated AND low-impact (missing nonce on an authed admin action that does not reach a sensitive sink) -> DEPRIORITIZE, do not deep-trace. Type B = unauth/low-priv reaching a sensitive sink -> report with full flow. VDP-eligible unconditional classes = SQLi / RCE / PHP Object Injection.

OUTPUT: Return the structured object. For EVERY candidate give the exact file, line, entry point, precise auth level, whether a nonce and capability check exist, the sink, the tainted input, and a short data-flow trace. Be honest: only report a candidate if you actually traced input to sink. If you find nothing, still fill sweep_summary describing every entry point you checked and why each was safe (0 candidates is a valid, useful result — but "checked and safe" must be distinguishable from "did not look"). Do NOT over-claim: if a gate exists, say so and do not list it as a finding.`
}

function verifyPrompt(p, c) {
  return `You are an adversarial verifier in an AUTHORIZED WordPress plugin security lab. A prior reviewer claims this candidate vulnerability. Your job is to REFUTE it by reading the actual source. Default to is_real=false if you cannot positively confirm the full chain.

PLUGIN: ${p.slug} v${p.version}   SOURCE: ${p.path}
CANDIDATE: ${c.vuln_class} — ${c.title}
  file:line   ${c.file}:${c.line}
  entry_point ${c.entry_point}
  claimed auth_required: ${c.auth_required}   nonce_checked: ${c.nonce_checked}   cap_checked: ${c.cap_checked}
  sink: ${c.sink || '(unspecified)'}
  tainted_input: ${c.tainted_input || '(unspecified)'}
  claimed flow: ${c.data_flow || '(unspecified)'}

Use the Bash tool (\`grep -rn\` / \`rg --no-ignore\`) and Read — the Grep tool is blinded by .gitignore for plugins/. Verify each link independently:
1. Is the entry point ACTUALLY registered and reachable at the claimed auth level? Re-check for _nopriv_, permission_callback, and any nonce/cap check the reviewer may have missed (also in loader/wrapper/base classes, not just the handler). A nonce printed on a public page is not a gate; a nonce printed only on an authed admin page IS.
2. Does tainted input REALLY reach the sink UNSANITIZED? Check for esc_*, sanitize_*, absint, prepared statements, allow-lists, is_admin(), wp_verify_nonce between source and sink.
3. Is the sink actually dangerous in this context (e.g. $wpdb->prepare used correctly = not SQLi; esc_url before wp_remote_get limits SSRF)?
Report: is_real, reachable_unauth, sink_reached, the corrected auth level, a crisp refutation-or-confirmation, a severity guess, and whether it merits dynamic PoC (recommend_dynamic).`
}

const results = await pipeline(
  PLUGINS,
  (p) => agent(readPrompt(p), { schema: FINDINGS_SCHEMA, phase: 'Read', label: `read:${p.slug}` }),
  (read, p) => {
    if (!read || !read.candidates || read.candidates.length === 0) {
      return { slug: p.slug, version: p.version, sweep_summary: read ? read.sweep_summary : 'agent returned null', candidates: [] }
    }
    return parallel(
      read.candidates.map((c) => () =>
        agent(verifyPrompt(p, c), { schema: VERDICT_SCHEMA, phase: 'Verify', label: `verify:${p.slug}:${c.vuln_class}` })
          .then((v) => ({ ...c, verdict: v }))
          .catch(() => ({ ...c, verdict: null }))
      )
    ).then((verified) => ({ slug: p.slug, version: p.version, sweep_summary: read.sweep_summary, candidates: verified }))
  }
)

return results
