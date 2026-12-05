import type { Finding, Severity } from "./types.ts";
import { getLine, lineStarts, offsetToLineCol, truncate } from "./util.ts";

export type Language = "javascript" | "python" | "go" | "java" | "php" | "ruby" | "csharp" | "unknown";

export interface SastRule {
  id: string;
  title: string;
  languages: Language[] | "*";
  severity: Severity;
  cwe: string;
  re: RegExp;
  fix: string;
}

const JS: Language[] = ["javascript"];
const PY: Language[] = ["python"];
const GO: Language[] = ["go"];
const JAVA: Language[] = ["java"];
const PHP: Language[] = ["php"];
const RB: Language[] = ["ruby"];
const CS: Language[] = ["csharp"];

const SQL_KW = String.raw`(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|MERGE)\b[^"'\x60\n]*`;

export const SAST_RULES: SastRule[] = [
  // SQL injection
  {
    id: "sqli/template-literal",
    title: "SQL query built with template literal interpolation",
    languages: JS,
    severity: "high",
    cwe: "CWE-89",
    re: new RegExp(String.raw`\x60\s*${SQL_KW}\$\{`, "gi"),
    fix: "Use parameterized queries (e.g. db.query('SELECT … WHERE id = $1', [id])) or a query builder/ORM with bound parameters.",
  },
  {
    id: "sqli/string-concat",
    title: "SQL query built with string concatenation",
    languages: "*",
    severity: "high",
    cwe: "CWE-89",
    re: new RegExp(String.raw`["']\s*${SQL_KW}["']\s*(?:\+|\.|&)\s*[A-Za-z_$]`, "gi"),
    fix: "Never concatenate untrusted input into SQL. Use prepared statements with placeholders.",
  },
  {
    id: "sqli/python-format",
    title: "SQL query built with f-string / % / .format()",
    languages: PY,
    severity: "high",
    cwe: "CWE-89",
    re: new RegExp(String.raw`(?:execute|executemany|raw|text)\s*\(\s*(?:f["']\s*${SQL_KW}\{|["']\s*${SQL_KW}["']\s*(?:%|\.format\())`, "gi"),
    fix: "Pass parameters separately: cursor.execute('SELECT … WHERE id = %s', (user_id,)).",
  },
  {
    id: "sqli/go-sprintf",
    title: "SQL query built with fmt.Sprintf",
    languages: GO,
    severity: "high",
    cwe: "CWE-89",
    re: new RegExp(String.raw`fmt\.Sprintf\(\s*["\x60]\s*${SQL_KW}%[sv]`, "gi"),
    fix: "Use db.Query(\"… WHERE id = $1\", id) with placeholders instead of fmt.Sprintf.",
  },
  {
    id: "sqli/java-statement",
    title: "JDBC Statement executed with concatenated query",
    languages: JAVA,
    severity: "high",
    cwe: "CWE-89",
    re: /\.(?:executeQuery|executeUpdate|execute|addBatch)\s*\(\s*"[^"]*"\s*\+/g,
    fix: "Use PreparedStatement with ? placeholders and setString/setInt.",
  },
  {
    id: "sqli/php-query",
    title: "SQL query with interpolated PHP variable",
    languages: PHP,
    severity: "high",
    cwe: "CWE-89",
    re: /(?:mysqli_query|->query|mysql_query|pg_query)\s*\([^;]*(?:"[^"]*\$[A-Za-z_]|\.\s*\$_(?:GET|POST|REQUEST|COOKIE))/g,
    fix: "Use PDO prepared statements: $stmt = $pdo->prepare('… WHERE id = ?'); $stmt->execute([$id]);",
  },
  {
    id: "sqli/orm-raw",
    title: "Raw ORM query with interpolation",
    languages: "*",
    severity: "high",
    cwe: "CWE-89",
    re: /\.(?:\$queryRawUnsafe|\$executeRawUnsafe|raw|whereRaw|orderByRaw|extra|RawSQL|find_by_sql)\s*\(\s*(?:\x60[^\x60]*\$\{|f["']|["'][^"']*["']\s*\+|"[^"]*#\{)/g,
    fix: "Use the ORM's parameterized raw API (e.g. Prisma $queryRaw tagged template, Knex bindings).",
  },
  // Command injection
  {
    id: "cmdi/node-exec",
    title: "child_process exec with dynamic command",
    languages: JS,
    severity: "critical",
    cwe: "CWE-78",
    re: /\b(?:exec|execSync)\s*\(\s*(?:\x60[^\x60]*\$\{|["'][^"']*["']\s*\+|[A-Za-z_$][\w$.]*\s*[,)])/g,
    fix: "Use execFile/spawn with an argument array (no shell) and validate inputs against an allow-list.",
  },
  {
    id: "cmdi/node-spawn-shell",
    title: "spawn/execFile with shell: true",
    languages: JS,
    severity: "high",
    cwe: "CWE-78",
    re: /\b(?:spawn|spawnSync|execFile|execFileSync)\s*\([^)]*shell\s*:\s*true/g,
    fix: "Remove shell: true and pass arguments as an array.",
  },
  {
    id: "cmdi/python-shell",
    title: "subprocess with shell=True",
    languages: PY,
    severity: "high",
    cwe: "CWE-78",
    re: /subprocess\.(?:run|call|check_call|check_output|Popen)\s*\([^)]*shell\s*=\s*True/g,
    fix: "Pass an argument list and keep shell=False (default). Use shlex.quote only as a last resort.",
  },
  {
    id: "cmdi/python-os-system",
    title: "os.system / os.popen with dynamic input",
    languages: PY,
    severity: "critical",
    cwe: "CWE-78",
    re: /\bos\.(?:system|popen|popen2|popen3)\s*\(\s*(?:f["']|["'][^"']*["']\s*(?:\+|%)|[A-Za-z_]\w*\s*\))/g,
    fix: "Replace with subprocess.run([...], shell=False) and validate arguments.",
  },
  {
    id: "cmdi/go-exec-shell",
    title: "exec.Command invoking a shell with dynamic input",
    languages: GO,
    severity: "high",
    cwe: "CWE-78",
    re: /exec\.Command(?:Context)?\(\s*(?:ctx\s*,\s*)?"(?:sh|bash|\/bin\/sh|\/bin\/bash|cmd(?:\.exe)?)"\s*,\s*"(?:-c|\/c)"/g,
    fix: "Call the target binary directly with separate arguments instead of sh -c.",
  },
  {
    id: "cmdi/java-runtime-exec",
    title: "Runtime.exec with concatenated command",
    languages: JAVA,
    severity: "critical",
    cwe: "CWE-78",
    re: /Runtime\.getRuntime\(\)\.exec\(\s*(?:"[^"]*"\s*\+|[a-z]\w*\s*\))/g,
    fix: "Use ProcessBuilder with a fixed command and argument list; validate inputs.",
  },
  {
    id: "cmdi/php-exec",
    title: "PHP shell execution with user input",
    languages: PHP,
    severity: "critical",
    cwe: "CWE-78",
    re: /\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\([^)]*\$(?:_GET|_POST|_REQUEST|_COOKIE|[a-z_]\w*)/g,
    fix: "Avoid shell execution; if unavoidable, use escapeshellarg() on every argument and an allow-list.",
  },
  {
    id: "cmdi/ruby-system",
    title: "Ruby shell execution with interpolation",
    languages: RB,
    severity: "critical",
    cwe: "CWE-78",
    re: /(?:\bsystem|\bexec|%x|\bspawn|Open3\.\w+)\s*[\(\[{]?\s*"[^"]*#\{/g,
    fix: "Use the multi-argument form: system('cmd', arg1, arg2).",
  },
  // Code injection / eval
  {
    id: "code/eval",
    title: "Dynamic code evaluation",
    languages: ["javascript", "python", "php", "ruby"],
    severity: "high",
    cwe: "CWE-95",
    re: /(?<![\w.])eval\s*\(\s*(?!["'][^"'+]*["']\s*\))[^)]/g,
    fix: "Remove eval. Use JSON.parse / ast.literal_eval or a dispatch table of allowed operations.",
  },
  {
    id: "code/py-exec",
    title: "Dynamic code execution (exec)",
    languages: ["python"],
    severity: "high",
    cwe: "CWE-95",
    re: /(?<![\w.])exec\s*\(\s*(?!["'][^"'+]*["']\s*\))[^)]/g,
    fix: "Remove exec. Use a dispatch table of allowed operations or ast.literal_eval for data.",
  },
  {
    id: "code/new-function",
    title: "new Function() with dynamic body",
    languages: JS,
    severity: "high",
    cwe: "CWE-95",
    re: /new\s+Function\s*\([^)]*[A-Za-z_$]\w*\s*\)/g,
    fix: "Avoid constructing functions from strings.",
  },
  {
    id: "code/settimeout-string",
    title: "setTimeout/setInterval with string argument",
    languages: JS,
    severity: "medium",
    cwe: "CWE-95",
    re: /\bset(?:Timeout|Interval)\s*\(\s*(?:["'\x60]|[A-Za-z_$]\w*\s*\+)/g,
    fix: "Pass a function instead of a string.",
  },
  {
    id: "code/vm-run",
    title: "Node vm module executing dynamic code",
    languages: JS,
    severity: "high",
    cwe: "CWE-94",
    re: /\bvm\.(?:runInNewContext|runInThisContext|runInContext|compileFunction)\s*\(/g,
    fix: "The vm module is not a security sandbox. Use isolated processes / isolated-vm for untrusted code.",
  },
  {
    id: "ssti/template-from-input",
    title: "Template rendered from a dynamic string (SSTI)",
    languages: "*",
    severity: "high",
    cwe: "CWE-1336",
    re: /\b(?:render_template_string|Template\(\s*(?:request|f["'])|Environment\([^)]*\)\.from_string|ejs\.render\(\s*req\.|Handlebars\.compile\(\s*req\.|pug\.render\(\s*req\.|nunjucks\.renderString\(\s*req\.)/g,
    fix: "Never compile templates from user input. Render fixed templates and pass data as context.",
  },
  // XSS / DOM sinks
  {
    id: "xss/innerhtml",
    title: "Assignment to innerHTML/outerHTML",
    languages: JS,
    severity: "medium",
    cwe: "CWE-79",
    re: /\.(?:innerHTML|outerHTML)\s*\+?=\s*(?!["'][^"'$]*["']\s*;?$)/gm,
    fix: "Use textContent, or sanitize with DOMPurify before inserting HTML.",
  },
  {
    id: "xss/document-write",
    title: "document.write with dynamic content",
    languages: JS,
    severity: "medium",
    cwe: "CWE-79",
    re: /document\.(?:write|writeln)\s*\(\s*(?!["'][^"']*["']\s*\))/g,
    fix: "Use DOM APIs (createElement, textContent) instead of document.write.",
  },
  {
    id: "xss/insert-adjacent",
    title: "insertAdjacentHTML with dynamic content",
    languages: JS,
    severity: "medium",
    cwe: "CWE-79",
    re: /\.insertAdjacentHTML\s*\(\s*["'][^"']+["']\s*,\s*(?!["'][^"']*["']\s*\))/g,
    fix: "Sanitize with DOMPurify or use insertAdjacentText.",
  },
  {
    id: "xss/dangerously-set",
    title: "React dangerouslySetInnerHTML",
    languages: JS,
    severity: "medium",
    cwe: "CWE-79",
    re: /dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*(?!DOMPurify|sanitize)/g,
    fix: "Sanitize HTML (DOMPurify.sanitize) before passing to dangerouslySetInnerHTML, or render as text.",
  },
  {
    id: "xss/vue-v-html",
    title: "Vue v-html / Angular bypassSecurityTrust",
    languages: "*",
    severity: "medium",
    cwe: "CWE-79",
    re: /\bv-html\s*=|bypassSecurityTrust(?:Html|Script|Url|ResourceUrl|Style)\s*\(/g,
    fix: "Avoid raw HTML bindings; sanitize server-side and client-side.",
  },
  {
    id: "xss/jquery-html",
    title: "jQuery .html() / $() with dynamic input",
    languages: JS,
    severity: "medium",
    cwe: "CWE-79",
    re: /\.(?:html|append|prepend|after|before|replaceWith)\s*\(\s*(?:[A-Za-z_$][\w$.]*\s*\+|\x60[^\x60]*\$\{|(?:location|document\.URL|window\.name))/g,
    fix: "Use .text() or sanitize before inserting HTML.",
  },
  {
    id: "xss/location-sink",
    title: "Navigation sink fed from URL/user data (open redirect / javascript: XSS)",
    languages: JS,
    severity: "medium",
    cwe: "CWE-601",
    re: /(?:location\.href|location|window\.location)\s*=\s*(?:[^;\n]*(?:location\.(?:hash|search)|searchParams\.get|req\.query|params\.|URLSearchParams))/g,
    fix: "Validate redirect targets against an allow-list of origins/paths and reject javascript: URLs.",
  },
  {
    id: "xss/reflected-response",
    title: "Request data reflected directly in response",
    languages: "*",
    severity: "high",
    cwe: "CWE-79",
    re: /(?:res\.send|res\.write|echo|print|HttpResponse|response\.getWriter\(\)\.(?:print|write))\s*\(?\s*(?:[^;\n]*\+\s*)?(?:req\.(?:query|params|body)|\$_(?:GET|POST|REQUEST)|request\.(?:args|GET|POST|form|getParameter))/g,
    fix: "HTML-encode output with your framework's templating engine (auto-escaping) instead of writing raw strings.",
  },
  {
    id: "xss/postmessage-wildcard",
    title: "postMessage with wildcard target origin",
    languages: JS,
    severity: "medium",
    cwe: "CWE-345",
    re: /\.postMessage\s*\([^)]*,\s*["']\*["']/g,
    fix: "Specify the exact target origin instead of '*'.",
  },
  {
    id: "xss/message-no-origin",
    title: "message event listener (verify origin check)",
    languages: JS,
    severity: "low",
    cwe: "CWE-346",
    re: /addEventListener\s*\(\s*["']message["']/g,
    fix: "Check event.origin against an allow-list before trusting event.data.",
  },
  // SSRF
  {
    id: "ssrf/fetch-user-url",
    title: "Server-side request to user-controlled URL",
    languages: "*",
    severity: "high",
    cwe: "CWE-918",
    re: /\b(?:fetch|axios(?:\.(?:get|post|request))?|got|request|http\.get|https\.get|requests\.(?:get|post|put|request)|urllib\.request\.urlopen|urlopen|http\.Get|http\.Post|HttpClient\.\w+|file_get_contents|curl_setopt\s*\([^,]+,\s*CURLOPT_URL|Net::HTTP\.get|URI\.open|RestTemplate\.\w+)\s*\(\s*(?:[^)\n]*?)(?:req\.(?:query|body|params)|request\.(?:args|GET|POST|form|json|getParameter|query_params)|\$_(?:GET|POST|REQUEST)|params\[|searchParams\.get|ctx\.(?:query|request))/g,
    fix: "Validate destination URLs against an allow-list, resolve DNS and block private/link-local ranges (169.254.169.254, 10/8, 127/8, ::1), and disable redirects.",
  },
  // Path traversal
  {
    id: "path/fs-user-input",
    title: "Filesystem access with user-controlled path",
    languages: "*",
    severity: "high",
    cwe: "CWE-22",
    re: /\b(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink|unlinkSync|sendFile|res\.download|open|os\.Open|ioutil\.ReadFile|os\.ReadFile|send_file|send_from_directory|File\.read|File\.open|new\s+File|Files\.(?:readAllBytes|newInputStream)|fopen|file_get_contents|include|require_once|include_once)\s*\(\s*[^)\n]*?(?:req\.(?:query|body|params)|request\.(?:args|GET|POST|form|getParameter)|\$_(?:GET|POST|REQUEST)|params\[|searchParams\.get|r\.URL\.Query)/g,
    fix: "Resolve the path and verify it stays inside an allowed base directory (path.resolve + startsWith), or map IDs to files server-side.",
  },
  {
    id: "path/zip-slip",
    title: "Archive extraction without path validation (Zip Slip)",
    languages: "*",
    severity: "medium",
    cwe: "CWE-22",
    re: /\b(?:extractall|ZipFile\([^)]*\)\.extract|tarfile\.open\([^)]*\)\.extractall|entry\.getName\(\)|\.entries\(\)|adm-zip|extractAllTo)\b/g,
    fix: "Validate each entry's resolved destination path stays within the target directory (Python 3.12+: extractall(filter='data')).",
  },
  // Insecure deserialization
  {
    id: "deser/python-pickle",
    title: "Unsafe deserialization (pickle/marshal/shelve)",
    languages: PY,
    severity: "critical",
    cwe: "CWE-502",
    re: /\b(?:pickle|cPickle|dill|marshal|shelve|joblib)\.(?:loads?|Unpickler|open)\s*\(/g,
    fix: "Never unpickle untrusted data. Use JSON, or safetensors for ML weights.",
  },
  {
    id: "deser/python-yaml",
    title: "yaml.load without SafeLoader",
    languages: PY,
    severity: "high",
    cwe: "CWE-502",
    re: /\byaml\.(?:load|load_all)\s*\((?![^)]*Loader\s*=\s*(?:yaml\.)?(?:Safe|CSafe)Loader)[^)]*\)/g,
    fix: "Use yaml.safe_load().",
  },
  {
    id: "deser/torch-load",
    title: "torch.load without weights_only=True",
    languages: PY,
    severity: "high",
    cwe: "CWE-502",
    re: /\btorch\.load\s*\((?![^)]*weights_only\s*=\s*True)[^)]*\)/g,
    fix: "Use torch.load(path, weights_only=True) or the safetensors format.",
  },
  {
    id: "deser/java-objectinputstream",
    title: "Java native deserialization",
    languages: JAVA,
    severity: "high",
    cwe: "CWE-502",
    re: /new\s+ObjectInputStream\s*\(|\.readObject\s*\(\s*\)|XMLDecoder\s*\(|enableDefaultTyping\s*\(|new\s+Yaml\s*\(\s*\)/g,
    fix: "Avoid native deserialization of untrusted data; use JSON with strict schemas or an ObjectInputFilter allow-list.",
  },
  {
    id: "deser/php-unserialize",
    title: "PHP unserialize on user input",
    languages: PHP,
    severity: "critical",
    cwe: "CWE-502",
    re: /\bunserialize\s*\(\s*\$(?:_GET|_POST|_REQUEST|_COOKIE|[a-z_]\w*)/g,
    fix: "Use json_decode, or pass ['allowed_classes' => false].",
  },
  {
    id: "deser/ruby-marshal",
    title: "Ruby Marshal.load / YAML.load",
    languages: RB,
    severity: "high",
    cwe: "CWE-502",
    re: /\b(?:Marshal\.load|YAML\.load(?!_file)|Psych\.load)\s*\(/g,
    fix: "Use YAML.safe_load or JSON.parse.",
  },
  {
    id: "deser/node-serialize",
    title: "node-serialize / funcster unserialize",
    languages: JS,
    severity: "critical",
    cwe: "CWE-502",
    re: /require\(\s*["'](?:node-serialize|serialize-to-js|funcster)["']\s*\)/g,
    fix: "Remove these packages; they execute functions during deserialization (RCE).",
  },
  {
    id: "deser/csharp-binaryformatter",
    title: ".NET BinaryFormatter / TypeNameHandling",
    languages: CS,
    severity: "critical",
    cwe: "CWE-502",
    re: /\bBinaryFormatter\b|TypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Auto|Objects)|\bLosFormatter\b|\bNetDataContractSerializer\b/g,
    fix: "Use System.Text.Json with explicit types; BinaryFormatter is obsolete and unsafe.",
  },
  // Prototype pollution / mass assignment
  {
    id: "proto/merge-user-input",
    title: "Deep merge of request body (prototype pollution)",
    languages: JS,
    severity: "medium",
    cwe: "CWE-1321",
    re: /\b(?:_\.merge|_\.defaultsDeep|merge|deepmerge|extend|\$\.extend\(\s*true)\s*\([^)]*req\.(?:body|query)/g,
    fix: "Validate input with a schema (zod), use Object.create(null) maps, and reject __proto__/constructor keys.",
  },
  {
    id: "massassign/body-to-model",
    title: "Request body passed directly to ORM create/update (mass assignment)",
    languages: "*",
    severity: "medium",
    cwe: "CWE-915",
    re: /\.(?:create|update|updateOne|findByIdAndUpdate|insert|save|assign|update_attributes|fill)\s*\(\s*(?:\{\s*\.\.\.)?(?:req\.body|request\.(?:json|POST|data)|params\.permit!|\$request->all\(\))/g,
    fix: "Pick explicit allowed fields (DTO / schema) instead of passing the whole request body.",
  },
  // Weak crypto
  {
    id: "crypto/weak-hash",
    title: "Weak hash algorithm (MD5/SHA-1)",
    languages: "*",
    severity: "medium",
    cwe: "CWE-328",
    re: /\b(?:createHash\s*\(\s*["'](?:md5|sha1|md4)["']|hashlib\.(?:md5|sha1)\s*\(|MessageDigest\.getInstance\s*\(\s*"(?:MD5|SHA-?1)"|md5\s*\(|sha1\s*\(|crypto\/md5|crypto\/sha1|Digest::(?:MD5|SHA1)|MD5\.Create\(|SHA1\.Create\()/gi,
    fix: "Use SHA-256+ for integrity, and bcrypt/scrypt/Argon2id for passwords.",
  },
  {
    id: "crypto/weak-cipher",
    title: "Weak cipher or ECB mode",
    languages: "*",
    severity: "high",
    cwe: "CWE-327",
    re: /\b(?:DES|3DES|TripleDES|RC4|RC2|Blowfish)\b|\b(?:aes-\d{3}-ecb|AES\/ECB|MODE_ECB|CipherMode\.ECB|createCipher\s*\()/gi,
    fix: "Use AES-256-GCM or ChaCha20-Poly1305 with a random nonce (createCipheriv).",
  },
  {
    id: "crypto/insecure-random",
    title: "Non-cryptographic RNG used for security value",
    languages: "*",
    severity: "medium",
    cwe: "CWE-338",
    re: /(?:token|secret|password|nonce|salt|otp|session|key|reset|csrf)\w*\s*[:=][^;\n]*(?:Math\.random\(\)|random\.(?:random|randint|choice)\(|rand\(\)|mt_rand\(|new\s+Random\(\))/gi,
    fix: "Use crypto.randomBytes / crypto.getRandomValues / secrets.token_urlsafe / SecureRandom.",
  },
  {
    id: "crypto/hardcoded-iv",
    title: "Hardcoded IV / salt",
    languages: "*",
    severity: "medium",
    cwe: "CWE-329",
    re: /\b(?:iv|salt|nonce)\s*[:=]\s*(?:Buffer\.from\(\s*)?["'][A-Za-z0-9+/=]{8,}["']/gi,
    fix: "Generate a fresh random IV/nonce per encryption and store it alongside the ciphertext.",
  },
  {
    id: "tls/verify-disabled",
    title: "TLS certificate verification disabled",
    languages: "*",
    severity: "high",
    cwe: "CWE-295",
    re: /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:0|false)|ServerCertificateValidationCallback\s*=|TrustAllCerts|ALLOW_ALL_HOSTNAME_VERIFIER|VERIFY_NONE/g,
    fix: "Keep certificate verification enabled; pin a custom CA bundle if you need private PKI.",
  },
  // Auth / JWT / sessions
  {
    id: "jwt/decode-without-verify",
    title: "JWT decoded without signature verification",
    languages: "*",
    severity: "high",
    cwe: "CWE-347",
    re: /\bjwt\.decode\s*\((?![^)]*(?:verify\s*=\s*True|algorithms))|verify_signature["']?\s*:\s*False|jwt\.ParseUnverified|\.parseUnsecuredClaims/g,
    fix: "Use jwt.verify / jwt.decode(..., algorithms=[...]) with a pinned algorithm and key.",
  },
  {
    id: "jwt/alg-none",
    title: "JWT 'none' algorithm accepted",
    languages: "*",
    severity: "critical",
    cwe: "CWE-327",
    re: /algorithms?\s*[:=]\s*\[?[^\]\n]*["']none["']/gi,
    fix: "Pin algorithms to a strong explicit list (e.g. ['RS256'] or ['HS256']).",
  },
  {
    id: "auth/cookie-insecure",
    title: "Cookie set without HttpOnly/Secure",
    languages: "*",
    severity: "low",
    cwe: "CWE-614",
    re: /(?:httpOnly|HttpOnly|http_only|secure)\s*[:=]\s*(?:false|False)/g,
    fix: "Set HttpOnly, Secure and SameSite=Lax/Strict on session cookies.",
  },
  {
    id: "auth/cors-wildcard-credentials",
    title: "CORS reflects any origin",
    languages: "*",
    severity: "medium",
    cwe: "CWE-942",
    re: /(?:origin\s*:\s*(?:true|["']\*["'])|Access-Control-Allow-Origin["']?\s*[,:]\s*["']\*["']|AllowAnyOrigin\(\)|CORS_ALLOW_ALL_ORIGINS\s*=\s*True|cors\(\s*\))/g,
    fix: "Restrict allowed origins to an explicit list, especially when credentials are enabled.",
  },
  {
    id: "auth/debug-enabled",
    title: "Debug mode enabled",
    languages: "*",
    severity: "low",
    cwe: "CWE-489",
    re: /\bDEBUG\s*=\s*True\b|app\.run\([^)]*debug\s*=\s*True|app\.debug\s*=\s*true/g,
    fix: "Disable debug mode in production; it can expose an interactive console (RCE) and stack traces.",
  },
  // XXE / regex / misc
  {
    id: "xxe/parser",
    title: "XML parser may resolve external entities (XXE)",
    languages: "*",
    severity: "medium",
    cwe: "CWE-611",
    re: /\b(?:DocumentBuilderFactory\.newInstance|SAXParserFactory\.newInstance|XMLInputFactory\.newInstance|etree\.(?:parse|fromstring|XMLParser)\s*\((?![^)]*resolve_entities\s*=\s*False)|libxmljs\.parseXml\([^)]*noent\s*:\s*true|LIBXML_NOENT|simplexml_load_string)/g,
    fix: "Disable DTDs/external entities (Java: disallow-doctype-decl; Python: defusedxml).",
  },
  {
    id: "redos/dynamic-regex",
    title: "RegExp built from user input (ReDoS / injection)",
    languages: JS,
    severity: "medium",
    cwe: "CWE-1333",
    re: /new\s+RegExp\s*\(\s*(?:req\.|request\.|params\.|query\.|[a-z]\w*\s*\+)/g,
    fix: "Escape user input (lodash.escapeRegExp) or use a linear-time engine (RE2).",
  },
  {
    id: "redos/nested-quantifier",
    title: "Regex with nested quantifiers (catastrophic backtracking)",
    languages: "*",
    severity: "low",
    cwe: "CWE-1333",
    re: /\((?:[^()]*[+*])\)[+*{]/g,
    fix: "Rewrite the regex to avoid nested quantifiers like (a+)+ or use RE2.",
  },
  {
    id: "nosql/operator-injection",
    title: "NoSQL query built from raw request object",
    languages: JS,
    severity: "high",
    cwe: "CWE-943",
    re: /\.(?:find|findOne|findOneAndUpdate|updateOne|deleteOne|countDocuments)\s*\(\s*(?:req\.(?:body|query)\b|\{[^}]*:\s*req\.(?:body|query)\.\w+\s*\})/g,
    fix: "Cast inputs to expected primitive types (String(x)) and use mongo-sanitize to strip $ operators.",
  },
  {
    id: "authz/idor-hint",
    title: "Object fetched by request ID without visible ownership check",
    languages: "*",
    severity: "low",
    cwe: "CWE-639",
    re: /\.(?:findById|findByPk|get_object_or_404|find|findUnique|getById)\s*\(\s*(?:\{\s*where\s*:\s*\{\s*id\s*:\s*)?(?:req\.params\.id|req\.query\.id|params\[:id\]|request\.args\.get\(["']id["']\)|\$_GET\[["']id["']\])/g,
    fix: "Scope the query by the authenticated user (e.g. where: { id, ownerId: session.userId }).",
  },
  {
    id: "log/sensitive-logging",
    title: "Sensitive value written to logs",
    languages: "*",
    severity: "low",
    cwe: "CWE-532",
    re: /(?:console\.(?:log|info|debug)|logger\.(?:info|debug|warn)|print|log\.Printf|System\.out\.println)\s*\([^)\n]*\b(?:password|passwd|secret|token|apiKey|api_key|authorization|creditCard|ssn)\b/gi,
    fix: "Redact secrets before logging.",
  },
];

export function detectLanguage(code: string, filename?: string): Language {
  const ext = filename?.split(".").pop()?.toLowerCase();
  if (ext) {
    if (["js", "jsx", "ts", "tsx", "mjs", "cjs", "vue", "svelte"].includes(ext)) return "javascript";
    if (ext === "py") return "python";
    if (ext === "go") return "go";
    if (["java", "kt", "scala"].includes(ext)) return "java";
    if (ext === "php") return "php";
    if (ext === "rb") return "ruby";
    if (ext === "cs") return "csharp";
  }
  if (/<\?php/.test(code)) return "php";
  if (/^\s*package\s+\w+\s*$/m.test(code) && /\bfunc\s+\w*\s*\(/.test(code)) return "go";
  if (/^\s*(?:public|private|protected)\s+(?:static\s+)?(?:class|void|[A-Z]\w*)\s/m.test(code) && /;\s*$/m.test(code)) {
    return /\busing\s+System|namespace\s+\w+/.test(code) ? "csharp" : "java";
  }
  if (/^\s*(?:def|class)\s+\w+.*:\s*$/m.test(code) || /^\s*(?:import|from)\s+\w+(?:\s+import)?/m.test(code) && !/;\s*$/m.test(code)) {
    if (/^\s*(?:require|def\s+\w+\s*$|end\s*$)/m.test(code) && /\bend\b/.test(code) && !/:\s*$/m.test(code)) return "ruby";
    return "python";
  }
  if (/\b(?:const|let|var|function|=>|require\(|import\s+.*from)\b/.test(code)) return "javascript";
  if (/\bend\s*$/m.test(code) && /\bdef\s/.test(code)) return "ruby";
  return "unknown";
}

export interface SastResult {
  language: Language;
  findings: Finding[];
  rulesChecked: number;
  ms: number;
}

export function scanCode(code: string, filename?: string): SastResult {
  const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();
  const language = detectLanguage(code, filename);
  const starts = lineStarts(code);
  const findings: Finding[] = [];
  const rules = SAST_RULES.filter((r) => r.languages === "*" || language === "unknown" || r.languages.includes(language));
  const seen = new Set<string>();
  for (const rule of rules) {
    rule.re.lastIndex = 0;
    for (const m of code.matchAll(rule.re)) {
      const { line, column } = offsetToLineCol(starts, m.index ?? 0);
      const lineText = getLine(code, starts, line);
      if (/^\s*(?:\/\/|#|\*|\/\*)/.test(lineText) && !/^\s*#\s*(?:include|!)/.test(lineText)) continue;
      if (/openhunt-ignore|nosec|nosemgrep/.test(lineText)) continue;
      const key = `${rule.id}:${line}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push({
        ruleId: rule.id,
        title: rule.title,
        severity: rule.severity,
        line,
        column,
        snippet: truncate(lineText.trim(), 200),
        fix: rule.fix,
        cwe: rule.cwe,
        category: rule.id.split("/")[0],
      });
    }
  }
  const t1 = typeof performance !== "undefined" ? performance.now() : Date.now();
  return { language, findings, rulesChecked: rules.length, ms: t1 - t0 };
}
