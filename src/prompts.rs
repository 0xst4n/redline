use crate::llm::ChatMessage;
use crate::models::{ArchMap, Finding, FolderSummary, RepoIndex};

#[derive(Debug, Clone)]
pub struct SecurityDomain {
    pub id: &'static str,
    pub title: &'static str,
    pub checklist: &'static str,
}

pub fn all_domains() -> Vec<SecurityDomain> {
    vec![
        SecurityDomain {
            id: "auth",
            title: "Authentication, Authorization, Session & IDOR/BOLA",
            checklist: "\
- Missing or bypassable authentication middleware on routes, controllers, GraphQL resolvers, or WebSocket handlers
- Broken Object Level Authorization (IDOR/BOLA): user-supplied IDs/UUIDs/filenames queried or modified without ownership/tenant checks
- Broken Function Level Authorization (BFLA) & privilege escalation: role/admin checks missing, client-controlled role fields, mass assignment of privilege flags
- JWT/session/cookie flaws: weak/hardcoded secrets, algorithm confusion (`none`, RS256->HS256), missing signature/expiry/issuer validation, predictable tokens, session fixation
- OAuth/SSO/password-reset/MFA/OTP logic flaws: token reuse, account takeover via email/host header, missing state/PKCE, brute-forceable codes",
        },
        SecurityDomain {
            id: "injection",
            title: "Injection, RCE, Deserialization, Path Traversal & XSS",
            checklist: "\
- SQL / NoSQL / LDAP / GraphQL / ORM raw-query injection via string concatenation, interpolation, or unsafe dynamic query builders
- OS command injection, CLI/subprocess argument injection (passing user-controlled values like branch/tag/file names to `git`, `tar`, `curl`, `exec.Command`, `NewCommand`, or `subprocess` without a `--` option separator), code execution (`eval`, `Function`), Server-Side Template Injection (SSTI)
- Unsafe deserialization (`pickle`, `yaml.load`, Java/PHP/.NET/Ruby native deserialization) and XML External Entity (XXE) injection
- Path traversal, symlink/TOCTOU, and cross-platform path-equivalence bypasses (case-insensitivity, Windows 8.3 short names like `git~1`, NTFS ADS like `::$INDEX_ALLOCATION` bypassing `.git` or directory checks), Zip Slip
- File upload flaws (unrestricted executable/HTML upload, MIME/extension bypass, path overwrite)
- Stored/reflected/DOM XSS, unsafe HTML rendering (`innerHTML`, `dangerouslySetInnerHTML`, `template.HTML`), and HTML/notebook sanitizer bypasses (`data:`, `javascript:` URIs)",
        },
        SecurityDomain {
            id: "web_logic",
            title: "SSRF, Web/API Boundaries & Business Logic",
            checklist: "\
- Server-Side Request Forgery (SSRF): user-controlled URLs, hosts, webhooks, redirects, PDF/image fetchers reaching internal services or cloud metadata
- Open redirects (`redirect_to` validation bypasses via `//`, `\\`, or scheme tricks), host-header injection, CRLF/header injection, HTTP request smuggling or proxy/nginx path-normalization mismatches
- CORS misconfigurations (reflected arbitrary Origin with credentials), CSRF on state-changing endpoints, WebSocket CSWSH
- Mass assignment / prototype pollution / unintended parameter binding
- Business logic & state flaws: race conditions / TOCTOU (double-spend, coupon/balance reuse), workflow step skipping, protected-branch or permission-check bypasses, negative quantities/prices, missing webhook signature verification
- Unrestricted resource consumption & missing rate limiting (OWASP API4): no rate limiting or lockout on auth/sensitive endpoints, unbounded list/query endpoints without pagination/limits, missing request/upload size caps, missing network/handshake deadlines (`SetDeadline`, `ReadHeaderTimeout`, `net.Listen`/`Accept` stalls), or algorithmic DoS (ReDoS)",
        },
        SecurityDomain {
            id: "crypto_config",
            title: "Cryptography, Secrets & Config/Infra",
            checklist: "\
- Hardcoded secrets, API keys, JWT signing keys, database credentials, private keys, or default admin credentials
- Weak cryptography: MD5/SHA1 for passwords or tokens, ECB mode, static IVs/salts, predictable randomness (`Math.random`, non-CSPRNG) for security tokens, timing-unsafe secret comparisons
- Disabled TLS verification (`verify=False`, `InsecureSkipVerify`, `rejectUnauthorized: false`, `TrustAllCerts`) or cleartext transport
- Infrastructure/config misconfigurations: debug mode enabled in production, overly permissive Dockerfile/container privileges, exposed debug/Swagger/Actuator/GraphiQL/admin endpoints, insecure reverse-proxy/CORS/Firebase rules",
        },
        SecurityDomain {
            id: "mobile",
            title: "Mobile Security Surfaces (Android / iOS / RN / Flutter)",
            checklist: "\
- Exported Android Activities, Services, BroadcastReceivers, or ContentProviders without proper permissions
- Insecure deep links, App Links, Universal Links, or custom URL schemes accepting untrusted intent/URL parameters
- WebView vulnerabilities: JavaScript enabled with untrusted URLs, `addJavascriptInterface` bridges, file/content URL access, missing origin checks
- Insecure local data storage: tokens/credentials/PII in `SharedPreferences`, `AsyncStorage`, `UserDefaults`, SQLite, logs, or `allowBackup=true`
- Insecure mobile transport: `NSAllowsArbitraryLoads`, `cleartextTrafficPermitted`, custom TrustManager/certificate pinning bypasses",
        },
    ]
}

const SYSTEM_BASE: &str = "\
You are a senior application security engineer conducting a one-shot source code review for vulnerability discovery.
Rules:
1. Report ONLY concrete, code-evidenced security vulnerabilities or plausible security leads grounded in the provided source files.
2. NEVER invent files, line numbers, symbols, or code that do not exist in the input. Cite exact `file` paths and 1-based line numbers from the numbered source listings.
3. Do NOT include verbose remediation, patching, or mitigation essays. Focus on vulnerability identification, preconditions, exact source-to-sink dataflow/logic trace, code locations, and security impact.
4. Be concise, precise, and strictly return valid JSON matching the requested schema with no extra commentary outside the JSON.";

pub fn build_scope_classification_messages(
    index: &RepoIndex,
    folders: &[FolderSummary],
) -> Vec<ChatMessage> {
    let mut folder_list = String::new();
    for f in folders.iter().take(100) {
        folder_list.push_str(&format!(
            "- {} | {} files | {} lines | ~{} tok | samples: {}\n",
            f.path,
            f.file_count,
            f.total_lines,
            f.estimated_tokens,
            f.sample_files.join(", ")
        ));
    }

    // Also list the largest individual files (and root-level files) so the LLM can flag
    // vendored bundles, data dumps, Postman collections, or generated files inside code folders.
    let mut by_size: Vec<&crate::models::FileEntry> = index.included_files.iter().collect();
    by_size.sort_by(|a, b| b.estimated_tokens.cmp(&a.estimated_tokens));
    let mut file_list = String::new();
    for f in by_size.iter().take(40) {
        file_list.push_str(&format!(
            "- {} | lang={} | {} lines | ~{} tok\n",
            f.rel_path, f.language, f.lines, f.estimated_tokens
        ));
    }

    let user = format!(
        "Repository: {}\nFrameworks: {:?}\n\
Folders currently included:\n{folder_list}\n\
Largest individual files currently included:\n{file_list}\n\
Task: Identify any FOLDERS or INDIVIDUAL FILES that should be excluded or confirmed before the security code review.\n\
Classify each non-obvious folder or notable individual file as:\n\
- \"keep\": first-party application code, API/web handlers, auth/middleware, database/models, security-relevant templates, infra/config\n\
- \"skip\": clearly non-code or third-party noise (vendored JS/CSS libraries, translation/locale files, static docs, sample/fixture/Postman data, generated assets)\n\
- \"unsure\": ambiguous folders or files where a human reviewer should decide (e.g. custom scripts, plugins, tools, migrations, large data/SQL files, or mixed folders)\n\n\
You may emit either folder prefixes (e.g. \"public/plugins\") OR exact individual file paths (e.g. \"public/js/vendor-bundle.js\"). \
Never skip \"(root)\" as a folder (you may still skip/unsure individual root files by exact filename). \
Only mark \"skip\" when confident it is not first-party security-relevant code; use \"unsure\" when in doubt.\n\
Return strict JSON with this exact schema:\n\
{{\n\
  \"folders\": [\n\
    {{ \"path\": \"exact/folder/or/file/path\", \"action\": \"keep | skip | unsure\", \"reason\": \"brief reason\" }}\n\
  ]\n\
}}",
        index.root, index.frameworks
    );

    vec![ChatMessage::system(SYSTEM_BASE), ChatMessage::user(user)]
}

pub fn build_stage1_messages(index: &RepoIndex) -> Vec<ChatMessage> {
    let mut summary = String::new();
    summary.push_str(&format!(
        "Repository: {}\nFiles included: {} (skipped: {})\nTotal lines: {}\nLanguages: {:?}\nFrameworks: {:?}\nManifests: {:?}\n\n",
        index.root,
        index.included_files.len(),
        index.skipped_files_count,
        index.total_lines,
        index.languages,
        index.frameworks,
        index.manifests
    ));

    summary.push_str("Indexed files (sorted by deterministic risk score):\n");
    // Cap file list summary to top 400 files so Stage 1 always stays compact.
    for f in index.included_files.iter().take(400) {
        let sigs: Vec<String> = f
            .signals
            .iter()
            .map(|s| format!("{}({})", s.category, s.count))
            .collect();
        summary.push_str(&format!(
            "- {} [lang={}, lines={}, risk={}, cfg={}, signals={}]\n",
            f.rel_path,
            f.language,
            f.lines,
            f.risk_score,
            f.is_config_or_infra,
            if sigs.is_empty() {
                "none".to_string()
            } else {
                sigs.join(",")
            }
        ));
    }

    let user = format!(
        "{summary}\n\
Task: Produce an Architecture & Attack-Surface Map as strict JSON with this exact schema:\n\
{{\n\
  \"app_summary\": \"2-3 sentence summary of what the application does\",\n\
  \"app_type\": \"e.g. Web API, Full-stack Web App, Mobile App, Hybrid\",\n\
  \"trust_boundaries\": [\"list of trust boundaries and untrusted inputs\"],\n\
  \"auth_model\": \"how authentication, sessions, and authorization appear to work\",\n\
  \"entrypoints\": [\"key route/controller/manifest files exposing external input\"],\n\
  \"high_risk_areas\": [\"specific files or subsystems most likely to contain vulnerabilities\"],\n\
  \"clusters\": [\n\
    {{\n\
      \"name\": \"short_cluster_name\",\n\
      \"rationale\": \"why these files belong together for cross-file review (e.g. routes + middleware + models)\",\n\
      \"files\": [\"exact/relative/path.ext\"]\n\
    }}\n\
  ]\n\
}}\n\
Group related files (entrypoints + auth middleware + services + models) into 3 to 10 logical clusters using exact relative paths from the list above."
    );

    vec![
        ChatMessage::system(SYSTEM_BASE),
        ChatMessage::user(user),
    ]
}

const FINDING_SCHEMA_INSTRUCTIONS: &str = "\
Return strict JSON matching this schema:\n\
{\n\
  \"findings\": [\n\
    {\n\
      \"title\": \"Concise vulnerability title\",\n\
      \"vuln_class\": \"e.g. SQL Injection, IDOR, SSRF, Broken Auth\",\n\
      \"cwe\": \"CWE-XXX\",\n\
      \"severity\": \"Critical | High | Medium | Low | Info\",\n\
      \"confidence\": \"High | Medium | Low\",\n\
      \"entrypoint\": \"HTTP route, deep link, handler, or exposed component\",\n\
      \"preconditions\": \"Unauthenticated, or required role/state/config\",\n\
      \"dataflow_trace\": [\"Step 1: source -> ...\", \"Step 2: ... -> sink\"],\n\
      \"locations\": [\n\
        {\n\
          \"file\": \"exact/relative/path.ext\",\n\
          \"start_line\": 10,\n\
          \"end_line\": 18,\n\
          \"role\": \"entrypoint | middleware | sink | config\",\n\
          \"snippet\": \"short exact code excerpt\"\n\
        }\n\
      ],\n\
      \"impact\": \"Concise description of what this weakness enables\"\n\
    }\n\
  ]\n\
}\n\
If no genuine vulnerabilities or leads exist in this scope, return {\"findings\": []}. Do NOT include remediation or fix advice.";

pub fn build_stage2_cluster_messages(
    arch_map: &ArchMap,
    cluster_name: &str,
    cluster_rationale: &str,
    focus_domains: &[SecurityDomain],
    numbered_cluster_code: &str,
) -> Vec<ChatMessage> {
    let arch_json = serde_json::to_string_pretty(arch_map).unwrap_or_default();
    let domain_summary: String = focus_domains
        .iter()
        .map(|d| format!("## {}\n{}\n", d.title, d.checklist))
        .collect::<Vec<_>>()
        .join("\n");

    let mut user = String::new();
    user.push_str("=== ARCHITECTURE & ATTACK-SURFACE MAP ===\n");
    user.push_str(&arch_json);
    user.push_str("\n\n");
    user.push_str(&format!(
        "=== CLUSTER: {} ===\nRationale: {}\n\n=== NUMBERED SOURCE FILES ===\n{}\n=== END SOURCE FILES ===\n\n",
        cluster_name, cluster_rationale, numbered_cluster_code
    ));
    user.push_str("=== SECURITY CHECKLIST ===\n");
    user.push_str(&domain_summary);
    user.push_str("\nTrace cross-file interactions within this cluster and against the global auth/trust model above. \
If a suspicious flow crosses into a file not included in this batch (e.g. a caller route, auth middleware, helper/model, or frontend component), \
use `grep_repo` and `read_lines` to inspect that file before deciding whether it is exploitable. \
If everything needed is already in this batch, return the JSON report directly without unnecessary tool calls.\n\n");
    user.push_str(FINDING_SCHEMA_INSTRUCTIONS);

    vec![
        ChatMessage::system(SYSTEM_BASE),
        ChatMessage::user(user),
    ]
}

/// Builds a dedicated Route-Table & Auth-Matrix pass that audits router registrations alongside
/// auth middleware to spot routes missing authentication, admin, or ownership middleware compared
/// to their siblings.
pub fn build_route_auth_matrix_messages(
    arch_map: &ArchMap,
    route_auth_code: &str,
) -> Vec<ChatMessage> {
    let arch_json = serde_json::to_string_pretty(arch_map).unwrap_or_default();

    let user = format!(
        "=== ARCHITECTURE & ATTACK-SURFACE MAP ===\n{arch_json}\n\n\
=== ROUTE REGISTRATIONS & AUTH MIDDLEWARE ===\n{route_auth_code}\n=== END ROUTE & AUTH CODE ===\n\n\
=== ROUTE-TABLE & AUTH-MATRIX AUDIT TASK ===\n\
You have read-only tools (`grep_repo`, `read_lines`, `list_files`) to inspect any handler referenced by a route.\n\
Audit every route group and individual endpoint above by comparing sibling routes and middleware chains:\n\
1. Endpoints or route groups missing authentication middleware (`reqToken`, `reqSignIn`, `require_auth`, etc.) that expose sensitive data, internal APIs, org/team info, or state-changing actions.\n\
2. Admin, org, repo, or write endpoints missing role/admin/repo-permission middleware.\n\
3. Utility/internal/debug/sanitizer/webhook endpoints exposed without auth or CSRF protection.\n\
Use `read_lines` or `grep_repo` to confirm whether the handler itself enforces auth before reporting. \
Then return ONLY the final strict JSON matching the schema below.\n\n\
{schema}",
        schema = FINDING_SCHEMA_INSTRUCTIONS
    );

    vec![ChatMessage::system(SYSTEM_BASE), ChatMessage::user(user)]
}

/// Builds a focused, per-category tool-enabled Sink-Hunter pass that starts from deterministic
/// sinks of one bug class across the entire repo and lets the model trace backwards to entrypoints.
pub fn build_category_sink_hunter_messages(
    arch_map: &ArchMap,
    category_title: &str,
    focus_instructions: &str,
    sink_report: &str,
) -> Vec<ChatMessage> {
    let arch_json = serde_json::to_string_pretty(arch_map).unwrap_or_default();

    let user = format!(
        "=== ARCHITECTURE & ATTACK-SURFACE MAP ===\n{arch_json}\n\n\
=== DETERMINISTIC SINKS ({category_title}) ===\n{sink_report}\n=== END SINKS ===\n\n\
=== FOCUSED SINK-HUNTER TASK: {category_title} ===\n\
You have read-only tools (`grep_repo`, `read_lines`, `list_files`) to trace callers, route registrations, \
middleware, and helpers anywhere in the repository.\n\
{focus_instructions}\n\
Use `grep_repo` and `read_lines` to verify whether untrusted/user-controlled input reaches each promising sink \
and whether validation or auth actually blocks it. Then return ONLY the final strict JSON matching the schema below.\n\n\
{schema}",
        schema = FINDING_SCHEMA_INSTRUCTIONS
    );

    vec![ChatMessage::system(SYSTEM_BASE), ChatMessage::user(user)]
}

/// Builds a generic, language-agnostic Software Composition Analysis (SCA) / Dependency Audit pass
/// over manifest files (`go.mod`, `package.json`, `requirements.txt`, `Cargo.toml`, `pom.xml`, `Dockerfile`, etc.).
pub fn build_sca_dependency_messages(
    arch_map: &ArchMap,
    manifests_code: &str,
) -> Vec<ChatMessage> {
    let arch_json = serde_json::to_string_pretty(arch_map).unwrap_or_default();

    let user = format!(
        "=== ARCHITECTURE & ATTACK-SURFACE MAP ===\n{arch_json}\n\n\
=== DEPENDENCY MANIFESTS & CONTAINER BASES ===\n{manifests_code}\n=== END MANIFESTS ===\n\n\
=== SOFTWARE COMPOSITION ANALYSIS (SCA) TASK ===\n\
You have read-only tools (`grep_repo`, `read_lines`, `list_files`) to verify whether a dependency is actually imported \
and reachable from untrusted input.\n\
Audit the manifests and container base images above generically for:\n\
1. Pinned third-party packages, frameworks, or base images with well-known, high-impact security vulnerabilities or end-of-life/unmaintained security-critical libraries (e.g., JWT/crypto/auth/XML/YAML/HTTP/git/template/archive parsers). Mark CVE-based findings as `Medium` or `Low` confidence unless you confirm the vulnerable API is called in code via `grep_repo`.\n\
2. Unpinned, wildcard, or floating dependency/base-image tags (`*`, `latest`, unpinned `>=`) in security-sensitive or production builds.\n\
3. Insecure container/build posture in `Dockerfile` (running as root, unverified curl-pipe-shell installs, hardcoded secrets in ENV/ARG).\n\
Do NOT invent CVE numbers you are not sure of—describe the concrete risk and cite exact manifest lines. \
Return ONLY the final strict JSON matching the schema below.\n\n\
{schema}",
        schema = FINDING_SCHEMA_INSTRUCTIONS
    );

    vec![ChatMessage::system(SYSTEM_BASE), ChatMessage::user(user)]
}

pub fn build_stage3_critic_messages(
    arch_map: &ArchMap,
    raw_findings: &[Finding],
    verification_code_context: &str,
) -> Vec<ChatMessage> {
    let arch_json = serde_json::to_string_pretty(arch_map).unwrap_or_default();
    let findings_json = serde_json::to_string_pretty(raw_findings).unwrap_or_default();

    let user = format!(
        "=== ARCHITECTURE MAP ===\n{arch_json}\n\n\
=== REFERENCED SOURCE CODE (SLICED WINDOWS) ===\n{verification_code_context}\n\n\
=== CANDIDATE FINDINGS FROM STAGE 2 ===\n{findings_json}\n\n\
=== STAGE 3 CRITIC & DEDUPLICATION TASK ===\n\
You are a skeptical senior security reviewer validating candidate findings.\n\
You also have read-only tools (`read_lines`, `grep_repo`, `list_files`) to inspect any unseen file, \
route registration, middleware, template, or helper before deciding!\n\
1. Deduplicate overlapping findings that describe the same root cause (merge the best locations/traces).\n\
2. Verify each candidate against the actual source code:\n\
   - Is the input actually untrusted/reachable from an entrypoint?\n\
   - Does middleware, ORM parameterization, validation, or access control already prevent it?\n\
   - If a finding references unseen code (e.g., template escaping, webhook delivery, route middleware), \
use `grep_repo` / `read_lines` to check it instead of guessing or dropping it unverified.\n\
3. Drop clear hallucinations, non-security style nits, or findings clearly blocked by verified controls (record a brief reason in `dropped_reasons`).\n\
4. Split all surviving items into:\n\
   - `verified_findings`: High or Medium confidence vulnerabilities clearly supported by the code.\n\
   - `manual_leads`: Low confidence or partially verified leads that warrant manual pentester inspection (e.g., depends on runtime config or unseen external service).\n\
5. Assign sequential IDs (`RED-001`, `RED-002`, ...) and add a brief `critic_notes` field explaining why each finding survived.\n\
6. Sort `verified_findings` and `manual_leads` by severity (Critical -> High -> Medium -> Low -> Info) then confidence.\n\n\
Return strict JSON matching this schema:\n\
{{\n\
  \"verified_findings\": [ /* Finding objects */ ],\n\
  \"manual_leads\": [ /* Finding objects */ ],\n\
  \"dropped_count\": 0,\n\
  \"dropped_reasons\": [\"short reason for each dropped duplicate or false positive\"]\n\
}}"
    );

    vec![ChatMessage::system(SYSTEM_BASE), ChatMessage::user(user)]
}
