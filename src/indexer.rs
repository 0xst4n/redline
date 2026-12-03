use crate::models::{FileEntry, FolderSummary, RepoIndex, SignalHit};
use anyhow::{Context, Result};
use ignore::WalkBuilder;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::OnceLock;

const MAX_FILE_BYTES: u64 = 256 * 1024; // 256 KB per file cap

struct SignalRule {
    category: &'static str,
    label: &'static str,
    weight: u32,
    regex: Regex,
}

fn signal_rules() -> &'static Vec<SignalRule> {
    static RULES: OnceLock<Vec<SignalRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let defs: &[(&str, &str, u32, &str)] = &[
            (
                "route",
                "HTTP/API route or handler",
                8,
                r#"(?i)(@(app|router|bp|blueprint)\.(route|get|post|put|delete|patch)|@(GetMapping|PostMapping|PutMapping|DeleteMapping|RequestMapping|HttpGet|HttpPost|Route)\b|\b(app|router|r|m|mux|e|gin)\.(get|post|put|delete|patch|use|handle|handlefunc|all|group|combo)\s*\(|Route::(get|post|put|delete|any)\s*\(|def\s+(get|post|put|delete)\s*\(\s*self\s*,\s*request)"#,
            ),
            (
                "auth",
                "Auth/session/access-control",
                8,
                r#"(?i)\b(jwt|jsonwebtoken|oauth|bearer|session|cookie|csrf|cors|rbac|is_admin|isAdmin|current_user|get_current_user|require_auth|authorize|authenticated|middleware|permission|role|password|bcrypt|argon2|pbkdf2|verify_token)\b"#,
            ),
            (
                "sqli",
                "SQL / raw query sink",
                10,
                r#"(?i)\b(execute|executemany|raw|rawQuery|createQuery|createNativeQuery|queryRaw|execRaw|SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b"#,
            ),
            (
                "exec_rce",
                "Command/code/template execution sink",
                12,
                r#"(?i)(\b(os\.system|subprocess\.(run|popen|call|check_output)|exec\.Command(Context)?|NewCommand\s*\(|ExecDir\s*\(|ExecTimeout\s*\(|RunCommand\s*\(|run_cmd\s*\(|execCmd\s*\(|child_process|execSync|spawnSync|shell_exec|passthru|proc_open|ProcessBuilder|Runtime\.getRuntime|eval\s*\(|new\s+Function\s*\(|render_template_string|dangerouslySetInnerHTML|innerHTML)\b)"#,
            ),
            (
                "deser",
                "Deserialization / XML sink",
                11,
                r#"(?i)\b(pickle\.loads?|yaml\.load\s*\(|unserialize\s*\(|ObjectInputStream|readObject|BinaryFormatter|Marshal\.load|XmlDocument|DocumentBuilderFactory|etree\.fromstring|SAXParser|XStream)\b"#,
            ),
            (
                "ssrf_net",
                "Outbound network / SSRF sink",
                7,
                r#"(?i)\b(requests\.(get|post|put|request)|httpx\.|urllib\.request|axios\.|fetch\s*\(|http\.(Get|Post|Do)|curl_exec|WebClient|RestTemplate|OkHttpClient|URLSession|HttpClient)\b"#,
            ),
            (
                "file_io",
                "File I/O / upload / archive sink",
                7,
                r#"(?i)\b(send_file|sendFile|MultipartFile|multer|readFile|readFileSync|writeFile|open\s*\(|os\.(Open|OpenFile|Create|ReadFile|WriteFile|Symlink)|ioutil\.ReadFile|ZipInputStream|ZipFile|tarfile|move_uploaded_file|path\.join|filepath\.(Join|Clean)|isRepositoryGitPath)\b"#,
            ),
            (
                "sanitizer_redirect",
                "Sanitizer / HTML / redirect sink",
                8,
                r#"(?i)\b(bluemonday|DOMPurify|bleach\.clean|sanitize\w*|template\.HTML|Redirect\s*\(|redirect_to|IsSameSite|AllowURLSchemes)\b"#,
            ),
            (
                "net_server",
                "Network listener / server deadline surface",
                6,
                r#"(?i)\b(net\.Listen|ssh\.NewServerConn|http\.Server|socket\.accept|ServerSocket|net\.createServer|SetDeadline|ReadHeaderTimeout)\b"#,
            ),
            (
                "crypto_secret",
                "Crypto / TLS / secret pattern",
                8,
                r#"(?i)(\b(md5|sha1|AES/ECB|DES|RC4|Math\.random|verify\s*=\s*False|InsecureSkipVerify|rejectUnauthorized\s*:\s*false|TrustAll|ALLOW_ALL_HOSTNAME_VERIFIER)\b|(api[_-]?key|secret[_-]?key|private[_-]?key|jwt[_-]?secret|client[_-]?secret)\s*[:=]\s*['"][^'"]{6,}['"])"#,
            ),
            (
                "mobile",
                "Mobile security surface",
                9,
                r#"(?i)\b(WebView|setJavaScriptEnabled|addJavascriptInterface|exported\s*=\s*["']true["']|allowBackup\s*=\s*["']true["']|cleartextTrafficPermitted|NSAllowsArbitraryLoads|SharedPreferences|AsyncStorage|SecureStore|Keychain|getIntent|intent\.getData|deepLink|UniversalLink|URLScheme)\b"#,
            ),
        ];

        defs.iter()
            .map(|(cat, label, weight, pat)| SignalRule {
                category: cat,
                label,
                weight: *weight,
                regex: Regex::new(pat).expect("valid built-in signal regex"),
            })
            .collect()
    })
}

const SKIP_DIRS: &[&str] = &[
    ".git",
    ".github",
    ".gitlab",
    ".circleci",
    ".husky",
    ".devcontainer",
    ".storybook",
    ".hg",
    ".svn",
    "node_modules",
    "bower_components",
    "vendor",
    "third_party",
    "dist",
    "build",
    "out",
    "target",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "Pods",
    ".gradle",
    ".idea",
    ".vscode",
    "coverage",
    "redline-out",
    "DerivedData",
    "Carthage",
];

const SKIP_FILENAMES: &[&str] = &[
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lockb",
    "cargo.lock",
    "poetry.lock",
    "pipfile.lock",
    "gemfile.lock",
    "composer.lock",
    "go.sum",
    "podfile.lock",
    "pubspec.lock",
    "gradle.lockfile",
    "packages.lock.json",
    "ds_store",
    ".ds_store",
    ".gitignore",
    ".gitattributes",
    ".gitmodules",
    ".dockerignore",
    ".npmignore",
    ".eslintignore",
    ".prettierignore",
    ".editorconfig",
    ".browserslistrc",
    ".nvmrc",
    ".node-version",
    ".python-version",
    ".ruby-version",
    ".tool-versions",
    ".flake8",
    ".pylintrc",
    ".mailmap",
    ".pre-commit-config.yaml",
    ".pre-commit-config.yml",
    "funding.yml",
    "funding.yaml",
    "dependabot.yml",
    "dependabot.yaml",
    "renovate.json",
    "codeowners",
    "license",
    "license.txt",
    "license.md",
    "copying",
    "notice",
    "authors",
    "contributors",
    "changelog",
    "tsconfig.json",
    "jsconfig.json",
    "babel.config.js",
    "babel.config.json",
    "postcss.config.js",
    "postcss.config.cjs",
    "tailwind.config.js",
    "tailwind.config.ts",
    "jest.config.js",
    "jest.config.ts",
    "vitest.config.ts",
    "vitest.config.js",
    "robots.txt",
    "humans.txt",
];

const BINARY_OR_ASSET_EXTS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "bmp", "ico", "webp", "svg", "tiff", "psd", "pdf", "doc", "docx",
    "xls", "xlsx", "ppt", "pptx", "zip", "tar", "gz", "bz2", "xz", "7z", "rar", "jar", "war",
    "ear", "apk", "ipa", "aab", "dex", "so", "dll", "exe", "dylib", "o", "a", "lib", "class",
    "pyc", "pyo", "wasm", "ttf", "otf", "woff", "woff2", "eot", "mp3", "mp4", "wav", "avi", "mov",
    "mkv", "flac", "ogg", "sqlite", "sqlite3", "db", "bin", "dat", "map", "pem", "p12", "jks",
    "keystore", "pb", "parquet",
    // Non-security docs, styles, and data noise
    "md", "mdx", "rst", "adoc", "css", "scss", "sass", "less", "styl", "snap", "csv", "tsv",
    "log", "po", "pot", "mo", "icns", "patch", "diff",
];

pub fn codebase_prompt_budget(context_window: usize, max_output_tokens: usize) -> usize {
    let overhead = max_output_tokens.saturating_add(12_000);
    let usable = context_window.saturating_sub(overhead);
    ((usable as f64) * 0.72) as usize
}

fn is_skipped_dir_component(name: &str) -> bool {
    SKIP_DIRS.iter().any(|d| d.eq_ignore_ascii_case(name))
}

fn is_skipped_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if SKIP_FILENAMES.iter().any(|f| *f == lower) {
        return true;
    }
    if lower.starts_with(".eslintrc")
        || lower.starts_with(".prettierrc")
        || lower.starts_with(".stylelintrc")
        || lower.starts_with(".babelrc")
        || lower.starts_with("tsconfig.")
        || lower.starts_with("license")
        || lower.starts_with("changelog")
        || lower.starts_with("readme")
    {
        return true;
    }
    // Skip .txt files except Python requirements*.txt
    if lower.ends_with(".txt") && !lower.contains("requirements") {
        return true;
    }
    if lower.ends_with(".min.js")
        || lower.ends_with(".min.css")
        || lower.ends_with(".bundle.js")
        || lower.ends_with(".chunk.js")
        || lower.ends_with(".d.ts")
    {
        return true;
    }
    false
}

fn is_binary_or_asset_ext(ext: &str) -> bool {
    let lower = ext.to_ascii_lowercase();
    BINARY_OR_ASSET_EXTS.iter().any(|e| *e == lower)
}

fn is_test_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    let wrapped = format!("/{lower}");
    if wrapped.contains("/test/")
        || wrapped.contains("/tests/")
        || wrapped.contains("/__tests__/")
        || wrapped.contains("/spec/")
        || wrapped.contains("/specs/")
        || wrapped.contains("/e2e/")
        || wrapped.contains("/cypress/")
        || wrapped.contains("/playwright/")
        || wrapped.contains("/fixtures/")
        || wrapped.contains("/mocks/")
        || wrapped.contains("/androidtest/")
    {
        return true;
    }
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    file_name.starts_with("test_")
        || file_name.contains(".test.")
        || file_name.contains(".spec.")
        || file_name.ends_with("_test.go")
        || file_name.ends_with("_test.py")
        || file_name.ends_with("_test.rb")
        || file_name.ends_with("_test.dart")
        || file_name.ends_with("_test.rs")
        || file_name.ends_with("test.java")
        || file_name.ends_with("tests.java")
        || file_name.ends_with("test.kt")
        || file_name.ends_with("tests.cs")
        || file_name.ends_with("test.php")
}

fn is_config_or_infra(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    let fname = lower.rsplit('/').next().unwrap_or(&lower);
    if fname.starts_with("dockerfile")
        || fname.starts_with("docker-compose")
        || fname.starts_with("nginx")
        || fname.starts_with("appsettings")
        || fname.starts_with("application.")
        || fname.starts_with("application-")
        || fname == "androidmanifest.xml"
        || fname == "info.plist"
        || fname == "network_security_config.xml"
        || fname == "web.config"
        || fname == "firebase.json"
        || fname == "app.json"
        || fname == "capacitor.config.json"
        || fname == "capacitor.config.ts"
        || fname == "manifest.json"
        || fname == ".env.example"
        || fname == ".env.sample"
        || fname == "serverless.yml"
        || fname == "serverless.yaml"
        || fname == "vercel.json"
        || fname == "netlify.toml"
    {
        return true;
    }
    matches!(
        Path::new(fname).extension().and_then(|e| e.to_str()),
        Some("entitlements" | "tf" | "hcl" | "conf")
    )
}

fn detect_language(rel_path: &str) -> String {
    let lower = rel_path.to_ascii_lowercase();
    let fname = lower.rsplit('/').next().unwrap_or(&lower);
    if fname.starts_with("dockerfile") {
        return "Dockerfile".to_string();
    }
    match Path::new(fname).extension().and_then(|e| e.to_str()) {
        Some("py") => "Python",
        Some("js" | "mjs" | "cjs" | "jsx") => "JavaScript",
        Some("ts" | "tsx") => "TypeScript",
        Some("go") => "Go",
        Some("java") => "Java",
        Some("kt" | "kts") => "Kotlin",
        Some("swift") => "Swift",
        Some("m" | "mm") => "Objective-C",
        Some("dart") => "Dart",
        Some("php" | "phtml") => "PHP",
        Some("cs" | "cshtml" | "razor") => "C#",
        Some("rb" | "erb") => "Ruby",
        Some("rs") => "Rust",
        Some("c" | "h") => "C",
        Some("cpp" | "cc" | "cxx" | "hpp") => "C++",
        Some("sql") => "SQL",
        Some("sh" | "bash" | "zsh") => "Shell",
        Some("ps1") => "PowerShell",
        Some("html" | "htm" | "jinja" | "j2" | "twig" | "ejs" | "hbs" | "vue" | "svelte") => {
            "HTML/Template"
        }
        Some("xml" | "plist" | "entitlements") => "XML/Plist",
        Some("json") => "JSON",
        Some("yaml" | "yml") => "YAML",
        Some("toml") => "TOML",
        Some("ini" | "properties" | "conf" | "cfg") => "Config",
        Some("graphql" | "gql") => "GraphQL",
        Some("proto") => "Protobuf",
        Some("tf" | "hcl") => "Terraform",
        Some("md") => "Markdown",
        _ => "Other",
    }
    .to_string()
}

fn detect_frameworks_from_manifest(rel_path: &str, content: &str, out: &mut BTreeSet<String>) {
    let lower_path = rel_path.to_ascii_lowercase();
    let fname = lower_path.rsplit('/').next().unwrap_or(&lower_path);
    let lower = content.to_ascii_lowercase();

    match fname {
        "package.json" => {
            for (needle, name) in [
                ("\"express\"", "Express"),
                ("\"fastify\"", "Fastify"),
                ("\"next\"", "Next.js"),
                ("\"@nestjs/", "NestJS"),
                ("\"koa\"", "Koa"),
                ("\"react-native\"", "React Native"),
                ("\"expo\"", "Expo"),
                ("\"@capacitor/", "Capacitor"),
                ("\"apollo-server\"", "Apollo GraphQL"),
                ("\"graphql\"", "GraphQL"),
                ("\"prisma\"", "Prisma"),
                ("\"sequelize\"", "Sequelize"),
                ("\"typeorm\"", "TypeORM"),
                ("\"mongoose\"", "Mongoose"),
            ] {
                if lower.contains(needle) {
                    out.insert(name.to_string());
                }
            }
        }
        "requirements.txt" | "pyproject.toml" | "pipfile" => {
            for (needle, name) in [
                ("django", "Django"),
                ("fastapi", "FastAPI"),
                ("flask", "Flask"),
                ("tornado", "Tornado"),
                ("aiohttp", "aiohttp"),
                ("sqlalchemy", "SQLAlchemy"),
                ("celery", "Celery"),
            ] {
                if lower.contains(needle) {
                    out.insert(name.to_string());
                }
            }
        }
        "go.mod" => {
            for (needle, name) in [
                ("github.com/gin-gonic/gin", "Gin"),
                ("github.com/labstack/echo", "Echo"),
                ("github.com/gofiber/fiber", "Fiber"),
                ("github.com/go-chi/chi", "Chi"),
                ("github.com/gorilla/mux", "Gorilla Mux"),
                ("gorm.io/gorm", "GORM"),
            ] {
                if lower.contains(needle) {
                    out.insert(name.to_string());
                }
            }
        }
        "pom.xml" | "build.gradle" | "build.gradle.kts" => {
            for (needle, name) in [
                ("spring-boot", "Spring Boot"),
                ("springframework", "Spring"),
                ("quarkus", "Quarkus"),
                ("micronaut", "Micronaut"),
                ("com.android.application", "Android"),
                ("androidx.", "AndroidX"),
                ("ktor", "Ktor"),
            ] {
                if lower.contains(needle) {
                    out.insert(name.to_string());
                }
            }
        }
        "composer.json" => {
            for (needle, name) in [
                ("laravel/framework", "Laravel"),
                ("symfony/", "Symfony"),
                ("slim/slim", "Slim"),
            ] {
                if lower.contains(needle) {
                    out.insert(name.to_string());
                }
            }
        }
        "gemfile" => {
            for (needle, name) in [("rails", "Ruby on Rails"), ("sinatra", "Sinatra")] {
                if lower.contains(needle) {
                    out.insert(name.to_string());
                }
            }
        }
        "pubspec.yaml" => {
            if lower.contains("flutter:") {
                out.insert("Flutter".to_string());
            }
        }
        "androidmanifest.xml" => {
            out.insert("Android".to_string());
        }
        "info.plist" => {
            out.insert("iOS/macOS".to_string());
        }
        _ => {
            if fname.ends_with(".csproj") && lower.contains("microsoft.net.sdk.web") {
                out.insert("ASP.NET Core".to_string());
            }
        }
    }
}

fn is_manifest_file(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    let fname = lower.rsplit('/').next().unwrap_or(&lower);
    matches!(
        fname,
        "package.json"
            | "requirements.txt"
            | "pyproject.toml"
            | "pipfile"
            | "go.mod"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
            | "composer.json"
            | "gemfile"
            | "pubspec.yaml"
            | "cargo.toml"
            | "androidmanifest.xml"
            | "info.plist"
    ) || fname.ends_with(".csproj")
}

fn extract_signals(content: &str) -> (Vec<SignalHit>, u32) {
    let rules = signal_rules();
    let mut hits = Vec::new();
    let mut score: u32 = 0;

    for rule in rules {
        let mut count = 0usize;
        let mut sample_lines = Vec::new();
        for (idx, line) in content.lines().enumerate() {
            if rule.regex.is_match(line) {
                count += 1;
                if sample_lines.len() < 5 {
                    sample_lines.push(idx + 1);
                }
            }
        }
        if count > 0 {
            let capped = (count as u32).min(6);
            score = score.saturating_add(rule.weight.saturating_mul(capped));
            hits.push(SignalHit {
                category: rule.category.to_string(),
                label: rule.label.to_string(),
                count,
                sample_lines,
            });
        }
    }
    (hits, score)
}

pub fn index_repository(root: &Path, include_tests: bool) -> Result<RepoIndex> {
    let canonical_root = std::fs::canonicalize(root)
        .with_context(|| format!("Target path does not exist: {}", root.display()))?;

    let mut total_files_scanned = 0usize;
    let mut skipped_files_count = 0usize;
    let mut included_files = Vec::new();
    let mut languages: BTreeMap<String, usize> = BTreeMap::new();
    let mut frameworks_set: BTreeSet<String> = BTreeSet::new();
    let mut manifests = Vec::new();
    let mut total_lines = 0usize;
    let mut estimated_tokens = 0usize;

    let walker = WalkBuilder::new(&canonical_root)
        .hidden(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
                if let Some(name) = entry.file_name().to_str() {
                    return !is_skipped_dir_component(name);
                }
            }
            true
        })
        .build();

    for result in walker {
        let entry = match result {
            Ok(e) => e,
            Err(_) => continue,
        };
        if !entry.file_type().map(|ft| ft.is_file()).unwrap_or(false) {
            continue;
        }
        total_files_scanned += 1;

        let path = entry.path();
        let rel = match path.strip_prefix(&canonical_root) {
            Ok(r) => r.to_string_lossy().replace('\\', "/"),
            Err(_) => continue,
        };

        let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if is_skipped_filename(fname) {
            skipped_files_count += 1;
            continue;
        }
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            if is_binary_or_asset_ext(ext) {
                skipped_files_count += 1;
                continue;
            }
        }

        let is_test = is_test_path(&rel);
        if is_test && !include_tests {
            skipped_files_count += 1;
            continue;
        }

        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => {
                skipped_files_count += 1;
                continue;
            }
        };
        if meta.len() == 0 || meta.len() > MAX_FILE_BYTES {
            skipped_files_count += 1;
            continue;
        }

        let raw_bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(_) => {
                skipped_files_count += 1;
                continue;
            }
        };
        // Skip binary files containing NUL bytes in prefix.
        if raw_bytes.iter().take(4096).any(|&b| b == 0) {
            skipped_files_count += 1;
            continue;
        }
        let content = match String::from_utf8(raw_bytes) {
            Ok(s) => s,
            Err(_) => {
                skipped_files_count += 1;
                continue;
            }
        };

        // Skip minified single-line files.
        let lines = content.lines().count().max(1);
        if content.len() > 8_192 && (content.len() / lines) > 500 {
            skipped_files_count += 1;
            continue;
        }

        let is_cfg = is_config_or_infra(&rel);
        let lang = detect_language(&rel);

        // Skip unrecognized/extensionless files unless they are known manifests or infra configs.
        if lang == "Other" && !is_cfg && !is_manifest_file(&rel) {
            skipped_files_count += 1;
            continue;
        }

        if is_manifest_file(&rel) {
            manifests.push(rel.clone());
            detect_frameworks_from_manifest(&rel, &content, &mut frameworks_set);
        }

        let (signals, mut risk_score) = extract_signals(&content);
        if is_cfg {
            risk_score = risk_score.saturating_add(10);
        }
        if is_manifest_file(&rel) {
            risk_score = risk_score.saturating_add(6);
        }

        // Numbered source adds ~7 bytes per line ("1234 | ") and code/punctuation tokenizes denser than prose (~2.5 chars/tok).
        let numbered_bytes = content.len().saturating_add(lines.saturating_mul(7));
        let file_tokens = ((numbered_bytes * 2) / 5).max(1);
        *languages.entry(lang.clone()).or_insert(0) += 1;
        total_lines += lines;
        estimated_tokens += file_tokens;

        included_files.push(FileEntry {
            rel_path: rel,
            language: lang,
            lines,
            bytes: content.len(),
            estimated_tokens: file_tokens,
            is_config_or_infra: is_cfg,
            is_test,
            risk_score,
            signals,
        });
    }

    // Sort deterministically: highest risk_score first, then path.
    included_files.sort_by(|a, b| {
        b.risk_score
            .cmp(&a.risk_score)
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });

    Ok(RepoIndex {
        root: canonical_root.to_string_lossy().to_string(),
        total_files_scanned,
        included_files,
        skipped_files_count,
        languages,
        frameworks: frameworks_set.into_iter().collect(),
        manifests,
        total_lines,
        estimated_tokens,
    })
}

/// Format a file with 1-based line numbers so the LLM can cite exact file:line locations.
pub fn read_numbered_file(root: &Path, rel_path: &str) -> Result<String> {
    let full = root.join(rel_path);
    let content = std::fs::read_to_string(&full)
        .with_context(|| format!("Failed to read {}", full.display()))?;
    let mut out = String::with_capacity(content.len() + 256);
    out.push_str(&format!("===== FILE: {} =====\n", rel_path));
    for (idx, line) in content.lines().enumerate() {
        out.push_str(&format!("{:>4} | {}\n", idx + 1, line));
    }
    out.push('\n');
    Ok(out)
}

/// Format merged 1-based line windows (with `margin` lines before/after each range) from a file.
pub fn read_numbered_windows(
    root: &Path,
    rel_path: &str,
    ranges: &[(usize, usize)],
    margin: usize,
) -> Result<String> {
    let full = root.join(rel_path);
    let content = std::fs::read_to_string(&full)
        .with_context(|| format!("Failed to read {}", full.display()))?;
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() {
        return Ok(String::new());
    }
    let total = lines.len();

    let mut expanded: Vec<(usize, usize)> = ranges
        .iter()
        .map(|&(s, e)| {
            let s0 = s.max(1).min(total);
            let e0 = e.max(s0).min(total);
            (s0.saturating_sub(margin).max(1), (e0 + margin).min(total))
        })
        .collect();
    expanded.sort_unstable();

    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (s, e) in expanded {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 + 3 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }

    let mut out = format!("===== FILE: {} (total {} lines) =====\n", rel_path, total);
    for (i, &(s, e)) in merged.iter().enumerate() {
        if i > 0 {
            out.push_str("  ...\n");
        }
        for (idx, line) in lines[(s - 1)..e].iter().enumerate() {
            out.push_str(&format!("{:>4} | {}\n", s + idx, line));
        }
    }
    out.push('\n');
    Ok(out)
}

/// Deterministically scans all indexed files for sinks matching the given signal categories
/// and returns a compact numbered report for a focused, tool-enabled Sink-Hunter pass.
pub fn collect_sinks_for_categories(
    root: &Path,
    index: &RepoIndex,
    categories: &[&str],
    max_chars: usize,
) -> String {
    let mut sections = Vec::new();
    let mut total_chars = 0usize;

    for entry in &index.included_files {
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        let mut labels: Vec<String> = Vec::new();

        for sig in &entry.signals {
            if categories.contains(&sig.category.as_str()) {
                labels.push(format!("{}({})", sig.category, sig.count));
                for &ln in sig.sample_lines.iter().take(6) {
                    ranges.push((ln, ln));
                }
            }
        }
        if ranges.is_empty() {
            continue;
        }
        if let Ok(snippet) = read_numbered_windows(root, &entry.rel_path, &ranges, 8) {
            let block = format!("--- SINKS [{}] ---\n{}", labels.join(", "), snippet);
            if total_chars + block.len() > max_chars && !sections.is_empty() {
                break;
            }
            total_chars += block.len();
            sections.push(block);
        }
    }

    sections.join("\n")
}

/// Collects the top route-registration files (by `route` signal count) and core auth middleware
/// files into a focused context for the dedicated Route-Table & Auth-Matrix pass.
pub fn collect_route_auth_context(root: &Path, index: &RepoIndex, max_tokens: usize) -> String {
    let mut route_files: Vec<(&FileEntry, usize)> = index
        .included_files
        .iter()
        .filter_map(|f| {
            let cnt: usize = f
                .signals
                .iter()
                .filter(|s| s.category == "route")
                .map(|s| s.count)
                .sum();
            if cnt >= 3 {
                Some((f, cnt))
            } else {
                None
            }
        })
        .collect();
    route_files.sort_by(|a, b| b.1.cmp(&a.1));

    if route_files.is_empty() {
        return String::new();
    }

    let mut auth_files: Vec<(&FileEntry, usize)> = index
        .included_files
        .iter()
        .filter_map(|f| {
            let p = f.rel_path.to_ascii_lowercase();
            let is_middleware = p.contains("middleware")
                || p.contains("context/auth")
                || p.contains("auth.go")
                || p.contains("auth.py")
                || p.contains("auth.ts")
                || p.contains("auth.js")
                || p.contains("security");
            if !is_middleware {
                return None;
            }
            let cnt: usize = f
                .signals
                .iter()
                .filter(|s| s.category == "auth")
                .map(|s| s.count)
                .sum();
            if cnt > 0 {
                Some((f, cnt))
            } else {
                None
            }
        })
        .collect();
    auth_files.sort_by(|a, b| b.1.cmp(&a.1));

    let mut out = String::new();
    let mut used_tokens = 0usize;
    let mut seen: BTreeSet<&str> = BTreeSet::new();

    for (entry, _) in route_files.into_iter().take(8) {
        if used_tokens + entry.estimated_tokens > max_tokens && !out.is_empty() {
            continue;
        }
        if let Ok(numbered) = read_numbered_file(root, &entry.rel_path) {
            used_tokens += entry.estimated_tokens;
            seen.insert(&entry.rel_path);
            out.push_str(&numbered);
        }
    }

    for (entry, _) in auth_files.into_iter().take(4) {
        if seen.contains(entry.rel_path.as_str()) {
            continue;
        }
        if used_tokens + entry.estimated_tokens > max_tokens {
            continue;
        }
        if let Ok(numbered) = read_numbered_file(root, &entry.rel_path) {
            used_tokens += entry.estimated_tokens;
            out.push_str(&numbered);
        }
    }

    out
}

/// Collects dependency manifests (`package.json`, `go.mod`, `requirements.txt`, `pyproject.toml`,
/// `Cargo.toml`, `pom.xml`, `build.gradle`, `Gemfile`, `composer.json`, `*.csproj`, `Dockerfile`)
/// for a generic, language-agnostic SCA / Dependency Audit pass.
pub fn collect_dependency_manifests(root: &Path, index: &RepoIndex, max_chars: usize) -> String {
    let mut out = String::new();
    let mut seen: BTreeSet<&str> = BTreeSet::new();

    for rel in &index.manifests {
        if !seen.insert(rel.as_str()) {
            continue;
        }
        if let Ok(numbered) = read_numbered_file(root, rel) {
            if out.len() + numbered.len() > max_chars && !out.is_empty() {
                break;
            }
            out.push_str(&numbered);
        }
    }

    for entry in &index.included_files {
        if seen.contains(entry.rel_path.as_str()) {
            continue;
        }
        let lower = entry.rel_path.to_ascii_lowercase();
        let is_dep_or_base = lower.ends_with("dockerfile")
            || lower.contains("dockerfile.")
            || lower.ends_with(".csproj")
            || lower.ends_with("requirements.txt")
            || lower.ends_with("go.mod")
            || lower.ends_with("package.json")
            || lower.ends_with("cargo.toml")
            || lower.ends_with("pom.xml")
            || lower.ends_with("gemfile")
            || lower.ends_with("composer.json");
        if !is_dep_or_base {
            continue;
        }
        if let Ok(numbered) = read_numbered_file(root, &entry.rel_path) {
            if out.len() + numbered.len() > max_chars && !out.is_empty() {
                break;
            }
            seen.insert(&entry.rel_path);
            out.push_str(&numbered);
        }
    }

    out
}

/// Groups indexed files by their top-2-level folder (e.g. `internal/route`, `public/js`, `(root)`)
/// so the LLM can classify which folders are first-party code vs. vendored/noise/ambiguous.
pub fn summarize_folders(index: &RepoIndex) -> Vec<FolderSummary> {
    let mut map: BTreeMap<String, FolderSummary> = BTreeMap::new();
    for entry in &index.included_files {
        let parts: Vec<&str> = entry.rel_path.split('/').collect();
        let folder = match parts.len() {
            0 | 1 => "(root)".to_string(),
            2 => parts[0].to_string(),
            _ => format!("{}/{}", parts[0], parts[1]),
        };
        let rec = map.entry(folder.clone()).or_insert_with(|| FolderSummary {
            path: folder,
            file_count: 0,
            total_lines: 0,
            estimated_tokens: 0,
            sample_files: Vec::new(),
        });
        rec.file_count += 1;
        rec.total_lines += entry.lines;
        rec.estimated_tokens += entry.estimated_tokens;
        if rec.sample_files.len() < 4 {
            rec.sample_files.push(entry.rel_path.clone());
        }
    }
    let mut out: Vec<FolderSummary> = map.into_values().collect();
    out.sort_by(|a, b| b.estimated_tokens.cmp(&a.estimated_tokens));
    out
}

/// Removes files belonging to any excluded folder prefix and recalculates RepoIndex totals & strategy.
pub fn apply_excluded_folders(index: &mut RepoIndex, excluded_folders: &[String]) -> usize {
    if excluded_folders.is_empty() {
        return 0;
    }
    let normalized: Vec<String> = excluded_folders
        .iter()
        .map(|s| s.trim().trim_matches('/').replace('\\', "/"))
        .filter(|s| !s.is_empty() && s != "(root)")
        .collect();
    if normalized.is_empty() {
        return 0;
    }

    let before = index.included_files.len();
    index.included_files.retain(|f| {
        !normalized.iter().any(|prefix| {
            f.rel_path == *prefix || f.rel_path.starts_with(&format!("{}/", prefix))
        })
    });
    let removed = before.saturating_sub(index.included_files.len());
    if removed == 0 {
        return 0;
    }

    index.skipped_files_count += removed;
    index.total_lines = index.included_files.iter().map(|f| f.lines).sum();
    index.estimated_tokens = index
        .included_files
        .iter()
        .map(|f| f.estimated_tokens)
        .sum();
    let mut langs: BTreeMap<String, usize> = BTreeMap::new();
    for f in &index.included_files {
        *langs.entry(f.language.clone()).or_insert(0) += 1;
    }
    index.languages = langs;
    removed
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn indexes_web_repo_and_filters_tests_and_lockfiles() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies": {"express": "^4.18.0"}}"#,
        )
        .unwrap();
        fs::write(dir.path().join("package-lock.json"), "{}").unwrap();
        fs::write(dir.path().join("README.md"), "# Demo app").unwrap();
        fs::write(dir.path().join(".gitignore"), "node_modules/\n").unwrap();
        fs::write(dir.path().join("LICENSE"), "MIT").unwrap();
        fs::write(dir.path().join("requirements.txt"), "flask==3.0.0\n").unwrap();
        fs::create_dir_all(dir.path().join(".github")).unwrap();
        fs::write(dir.path().join(".github/FUNDING.yml"), "github: user\n").unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("src/server.js"),
            "const app = require('express')();\napp.get('/user', (req, res) => db.raw('SELECT * FROM users WHERE id=' + req.query.id));\n",
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("tests")).unwrap();
        fs::write(dir.path().join("tests/server.test.js"), "test('ok', () => {});").unwrap();

        let idx = index_repository(dir.path(), false).unwrap();
        assert!(idx.frameworks.contains(&"Express".to_string()));
        assert!(idx.included_files.iter().any(|f| f.rel_path == "src/server.js"));
        assert!(idx.included_files.iter().any(|f| f.rel_path == "requirements.txt"));
        assert!(!idx.included_files.iter().any(|f| f.rel_path.contains("lock")));
        assert!(!idx.included_files.iter().any(|f| f.rel_path.contains("test")));
        assert!(!idx.included_files.iter().any(|f| f.rel_path == "README.md"));
        assert!(!idx.included_files.iter().any(|f| f.rel_path == ".gitignore"));
        assert!(!idx.included_files.iter().any(|f| f.rel_path == "LICENSE"));
        assert!(!idx.included_files.iter().any(|f| f.rel_path.contains("FUNDING")));

        let server = idx
            .included_files
            .iter()
            .find(|f| f.rel_path == "src/server.js")
            .unwrap();
        assert!(server.risk_score > 0);
        assert!(server.signals.iter().any(|s| s.category == "route"));
        assert!(server.signals.iter().any(|s| s.category == "sqli"));
    }
}
