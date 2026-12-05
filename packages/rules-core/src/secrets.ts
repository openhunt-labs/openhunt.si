import type { Finding, Severity } from "./types.ts";
import { getLine, lineStarts, mask, offsetToLineCol, shannonEntropy, truncate } from "./util.ts";

interface SecretPattern {
  id: string;
  provider: string;
  re: RegExp;
  severity: Severity;
  /** Capture group holding the secret value (defaults to whole match). */
  group?: number;
}

const p = (id: string, provider: string, re: RegExp, severity: Severity = "high", group?: number): SecretPattern => ({
  id,
  provider,
  re,
  severity,
  group,
});

export const SECRET_PATTERNS: SecretPattern[] = [
  // Cloud
  p("aws-access-key-id", "AWS Access Key ID", /\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})\b/g, "critical", 1),
  p("aws-secret-key", "AWS Secret Access Key", /aws_?secret_?access_?key["'\s:=]+([A-Za-z0-9/+=]{40})\b/gi, "critical", 1),
  p("aws-mws", "Amazon MWS Token", /amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g, "high"),
  p("gcp-api-key", "Google API Key", /\bAIza[0-9A-Za-z\-_]{35}\b/g, "high"),
  p("gcp-service-account", "GCP Service Account JSON", /"type"\s*:\s*"service_account"/g, "critical"),
  p("gcp-oauth-client-secret", "Google OAuth Client Secret", /\bGOCSPX-[A-Za-z0-9_-]{28}\b/g, "high"),
  p("azure-storage-key", "Azure Storage Account Key", /AccountKey=([A-Za-z0-9+/=]{88})/g, "critical", 1),
  p("azure-sas", "Azure SAS Token", /[?&]sig=[A-Za-z0-9%]{43,}(?:&|$)/g, "high"),
  p("azure-ad-client-secret", "Azure AD Client Secret", /\b[a-zA-Z0-9_~.]{3}\dQ~[a-zA-Z0-9_~.-]{31,34}\b/g, "high"),
  p("digitalocean-token", "DigitalOcean Token", /\bdo[pro]_v1_[a-f0-9]{64}\b/g, "high"),
  p("heroku-api-key", "Heroku API Key", /heroku[a-z_-]*["'\s:=]+([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/gi, "high", 1),
  p("alibaba-access-key", "Alibaba Cloud AccessKey ID", /\bLTAI[A-Za-z0-9]{20}\b/g, "high"),
  p("cloudflare-api-token", "Cloudflare API Token", /cloudflare[a-z_-]*["'\s:=]+([A-Za-z0-9_-]{40})\b/gi, "high", 1),
  p("fly-token", "Fly.io Token", /\bfo1_[A-Za-z0-9_-]{43}\b/g, "high"),
  p("vercel-token", "Vercel Token", /vercel[a-z_-]*["'\s:=]+([A-Za-z0-9]{24})\b/gi, "high", 1),
  p("netlify-token", "Netlify Token", /netlify[a-z_-]*["'\s:=]+([A-Za-z0-9_-]{40,46})\b/gi, "high", 1),
  p("supabase-service-key", "Supabase Service Role Key", /\bsbp_[a-f0-9]{40}\b/g, "high"),
  // AI providers
  p("openai-key", "OpenAI API Key", /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}\b/g, "critical"),
  p("openai-key-generic", "OpenAI API Key", /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}\b/g, "critical"),
  p("anthropic-key", "Anthropic API Key", /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}\b/g, "critical"),
  p("groq-key", "Groq API Key", /\bgsk_[A-Za-z0-9]{52}\b/g, "high"),
  p("huggingface-token", "Hugging Face Token", /\bhf_[A-Za-z]{34}\b/g, "high"),
  p("replicate-token", "Replicate API Token", /\br8_[A-Za-z0-9]{37}\b/g, "high"),
  p("perplexity-key", "Perplexity API Key", /\bpplx-[A-Za-z0-9]{48}\b/g, "high"),
  p("xai-key", "xAI API Key", /\bxai-[A-Za-z0-9]{80}\b/g, "high"),
  p("cohere-key", "Cohere API Key", /cohere[a-z_-]*["'\s:=]+([A-Za-z0-9]{40})\b/gi, "high", 1),
  p("mistral-key", "Mistral API Key", /mistral[a-z_-]*["'\s:=]+([A-Za-z0-9]{32})\b/gi, "high", 1),
  p("langsmith-key", "LangSmith API Key", /\blsv2_(?:pt|sk)_[a-f0-9]{32}_[a-f0-9]{10}\b/g, "high"),
  p("pinecone-key", "Pinecone API Key", /\bpcsk_[A-Za-z0-9_]{60,}\b/g, "high"),
  // Source control / CI
  p("github-pat", "GitHub Personal Access Token", /\bghp_[A-Za-z0-9]{36}\b/g, "critical"),
  p("github-fine-grained", "GitHub Fine-grained PAT", /\bgithub_pat_[A-Za-z0-9_]{82}\b/g, "critical"),
  p("github-oauth", "GitHub OAuth Token", /\bgho_[A-Za-z0-9]{36}\b/g, "high"),
  p("github-app", "GitHub App Token", /\b(?:ghu|ghs)_[A-Za-z0-9]{36}\b/g, "high"),
  p("github-refresh", "GitHub Refresh Token", /\bghr_[A-Za-z0-9]{36,76}\b/g, "high"),
  p("gitlab-pat", "GitLab Personal Access Token", /\bglpat-[A-Za-z0-9_-]{20}\b/g, "critical"),
  p("gitlab-runner", "GitLab Runner Token", /\bglrt-[A-Za-z0-9_-]{20}\b/g, "high"),
  p("gitlab-pipeline", "GitLab Pipeline Trigger Token", /\bglptt-[a-f0-9]{40}\b/g, "high"),
  p("bitbucket-app-password", "Bitbucket App Password", /\bATBB[A-Za-z0-9_=.-]{28,}\b/g, "high"),
  p("npm-token", "npm Access Token", /\bnpm_[A-Za-z0-9]{36}\b/g, "critical"),
  p("pypi-token", "PyPI Upload Token", /\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}\b/g, "critical"),
  p("rubygems-key", "RubyGems API Key", /\brubygems_[a-f0-9]{48}\b/g, "high"),
  p("nuget-key", "NuGet API Key", /\boy2[a-z0-9]{43}\b/g, "medium"),
  p("docker-pat", "Docker Hub PAT", /\bdckr_pat_[A-Za-z0-9_-]{27}\b/g, "high"),
  p("circleci-token", "CircleCI Token", /circle[a-z_-]*["'\s:=]+([a-f0-9]{40})\b/gi, "high", 1),
  p("travis-token", "Travis CI Token", /travis[a-z_-]*["'\s:=]+([A-Za-z0-9]{22})\b/gi, "medium", 1),
  p("terraform-cloud", "Terraform Cloud Token", /\b[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{60,70}\b/g, "high"),
  p("pulumi-token", "Pulumi Access Token", /\bpul-[a-f0-9]{40}\b/g, "high"),
  p("doppler-token", "Doppler Token", /\bdp\.pt\.[A-Za-z0-9]{43}\b/g, "high"),
  p("vault-token", "HashiCorp Vault Token", /\bhvs\.[A-Za-z0-9_-]{90,}\b/g, "critical"),
  p("vault-batch-token", "HashiCorp Vault Batch Token", /\bhvb\.[A-Za-z0-9_-]{130,}\b/g, "high"),
  p("1password-secret", "1Password Service Account Token", /\bops_eyJ[A-Za-z0-9+/=]{250,}\b/g, "critical"),
  // Payments / commerce
  p("stripe-secret", "Stripe Secret Key", /\b(?:sk|rk)_live_[A-Za-z0-9]{24,}\b/g, "critical"),
  p("stripe-test", "Stripe Test Secret Key", /\b(?:sk|rk)_test_[A-Za-z0-9]{24,}\b/g, "low"),
  p("stripe-webhook", "Stripe Webhook Secret", /\bwhsec_[A-Za-z0-9]{32,}\b/g, "high"),
  p("square-token", "Square Access Token", /\bEAAA[A-Za-z0-9_-]{60}\b/g, "high"),
  p("square-oauth", "Square OAuth Secret", /\bsq0csp-[A-Za-z0-9_-]{43}\b/g, "high"),
  p("paypal-braintree", "PayPal Braintree Token", /\baccess_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}\b/g, "critical"),
  p("shopify-token", "Shopify Access Token", /\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b/g, "high"),
  p("adyen-key", "Adyen API Key", /\bAQE[a-zA-Z0-9]{5}[+/=a-zA-Z0-9]{60,}\b/g, "medium"),
  p("coinbase-key", "Coinbase API Key", /coinbase[a-z_-]*["'\s:=]+([A-Za-z0-9]{16})\b/gi, "medium", 1),
  // Messaging / comms
  p("slack-token", "Slack Token", /\bxox[abposr]-[0-9A-Za-z-]{10,}\b/g, "high"),
  p("slack-webhook", "Slack Webhook URL", /https:\/\/hooks\.slack\.com\/(?:services|workflows|triggers)\/[A-Za-z0-9/_-]{20,}/g, "high"),
  p("slack-app-token", "Slack App-Level Token", /\bxapp-\d-[A-Z0-9]+-\d+-[a-f0-9]{64}\b/g, "high"),
  p("discord-webhook", "Discord Webhook URL", /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{60,}/g, "high"),
  p("discord-bot-token", "Discord Bot Token", /\b[MNO][A-Za-z\d_-]{23,25}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,38}\b/g, "high"),
  p("telegram-bot", "Telegram Bot Token", /\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b/g, "high"),
  p("twilio-key", "Twilio API Key", /\bSK[0-9a-fA-F]{32}\b/g, "high"),
  p("twilio-account-sid", "Twilio Account SID", /\bAC[0-9a-f]{32}\b/g, "low"),
  p("sendgrid-key", "SendGrid API Key", /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, "critical"),
  p("mailgun-key", "Mailgun API Key", /\bkey-[0-9a-f]{32}\b/g, "high"),
  p("mailchimp-key", "Mailchimp API Key", /\b[0-9a-f]{32}-us\d{1,2}\b/g, "high"),
  p("postmark-token", "Postmark Server Token", /postmark[a-z_-]*["'\s:=]+([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/gi, "high", 1),
  p("resend-key", "Resend API Key", /\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{24}\b/g, "high"),
  p("microsoft-teams-webhook", "Microsoft Teams Webhook", /https:\/\/[a-z0-9]+\.webhook\.office\.com\/webhookb2\/[A-Za-z0-9@/-]{50,}/g, "medium"),
  // Observability / SaaS
  p("datadog-key", "Datadog API Key", /datadog[a-z_-]*["'\s:=]+([a-f0-9]{32})\b/gi, "high", 1),
  p("newrelic-key", "New Relic User API Key", /\bNRAK-[A-Z0-9]{27}\b/g, "high"),
  p("sentry-dsn", "Sentry DSN (with secret)", /https:\/\/[a-f0-9]{32}:[a-f0-9]{32}@[a-z0-9.-]+\/\d+/g, "medium"),
  p("sentry-token", "Sentry Auth Token", /\bsntrys_[A-Za-z0-9+/=_]{60,}\b/g, "high"),
  p("grafana-token", "Grafana Service Account Token", /\bglsa_[A-Za-z0-9]{32}_[a-f0-9]{8}\b/g, "high"),
  p("grafana-cloud", "Grafana Cloud Token", /\bglc_[A-Za-z0-9+/]{32,}={0,2}/g, "high"),
  p("linear-key", "Linear API Key", /\blin_api_[A-Za-z0-9]{40}\b/g, "high"),
  p("notion-token", "Notion Integration Token", /\b(?:secret_[A-Za-z0-9]{43}|ntn_[A-Za-z0-9]{46})\b/g, "high"),
  p("airtable-pat", "Airtable PAT", /\bpat[A-Za-z0-9]{14}\.[a-f0-9]{64}\b/g, "high"),
  p("atlassian-token", "Atlassian API Token", /\bATATT3[A-Za-z0-9_=-]{180,}\b/g, "high"),
  p("asana-pat", "Asana PAT", /\b\d\/\d{16}:[a-f0-9]{32}\b/g, "medium"),
  p("figma-pat", "Figma PAT", /\bfigd_[A-Za-z0-9_-]{40}\b/g, "medium"),
  p("dropbox-token", "Dropbox Access Token", /\bsl\.[A-Za-z0-9_-]{130,}\b/g, "high"),
  p("okta-token", "Okta API Token", /okta[a-z_-]*["'\s:=]+(00[A-Za-z0-9_-]{40})\b/gi, "high", 1),
  p("algolia-admin", "Algolia Admin Key", /algolia[a-z_-]*admin[a-z_-]*["'\s:=]+([a-f0-9]{32})\b/gi, "high", 1),
  p("mapbox-secret", "Mapbox Secret Token", /\bsk\.eyJ[A-Za-z0-9_-]{50,}\.[A-Za-z0-9_-]{20,}\b/g, "high"),
  p("contentful-token", "Contentful Delivery Token", /contentful[a-z_-]*["'\s:=]+([A-Za-z0-9_-]{43})\b/gi, "medium", 1),
  p("planetscale-token", "PlanetScale Token", /\bpscale_(?:tkn|pw|oauth)_[A-Za-z0-9_.-]{32,64}\b/g, "high"),
  p("shippo-token", "Shippo API Token", /\bshippo_(?:live|test)_[a-f0-9]{40}\b/g, "medium"),
  p("age-secret-key", "age Encryption Secret Key", /\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}\b/g, "critical"),
  // Crypto material
  p("private-key", "PEM Private Key", /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/g, "critical"),
  p("putty-key", "PuTTY Private Key", /PuTTY-User-Key-File-\d+:/g, "critical"),
  p("jwt", "JSON Web Token", /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, "medium"),
  // Connection strings
  p("db-connection-string", "Database URL with Credentials", /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql):\/\/[^\s:@/"']+:([^\s@/"']{3,})@[^\s"']+/gi, "critical", 1),
  p("basic-auth-url", "URL with Embedded Credentials", /\bhttps?:\/\/[^\s:@/"']+:([^\s@/"']{3,})@[A-Za-z0-9.-]+/g, "high", 1),
  // Generic assignments
  p(
    "generic-secret-assignment",
    "Hardcoded Secret Assignment",
    /\b[A-Za-z0-9_]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|auth[_-]?key|private[_-]?key|client[_-]?secret|access[_-]?key)[A-Za-z0-9_]*\s*[:=]\s*["'`]([^"'`\s]{8,})["'`]/gi,
    "medium",
    1,
  ),
];

const PLACEHOLDER_RE =
  /^(?:x+|\*+|\.+|<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\}|%[^%]+%|your[_-]?.*|change[_-]?me.*|example.*|placeholder.*|dummy.*|test.*|sample.*|redacted.*|null|none|undefined|true|false|process\.env.*|os\.environ.*)$/i;

function isPlaceholder(v: string): boolean {
  return PLACEHOLDER_RE.test(v) || /^(.)\1+$/.test(v);
}

const CLIENT_PREFIX_RE = /\b(NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|NUXT_PUBLIC_|PUBLIC_|GATSBY_|VUE_APP_)([A-Z0-9_]+)\s*=\s*(.+)/g;
const SENSITIVE_NAME_RE = /(SECRET|PRIVATE|PASSWORD|PASSWD|SERVICE_ROLE|ADMIN|TOKEN|DATABASE_URL|DB_URL|STRIPE_SK|SK_LIVE|API_KEY)/;

export interface SecretScanOptions {
  entropy?: boolean;
  /** When true, only scan lines added in a unified diff (lines starting with `+`). */
  diffMode?: boolean;
}

export function scanSecrets(text: string, opts: SecretScanOptions = {}): Finding[] {
  const { entropy = true } = opts;
  const diffMode = opts.diffMode ?? looksLikeDiff(text);
  const starts = lineStarts(text);
  const findings: Finding[] = [];
  const seen = new Set<string>();

  const lineAllowed = (line: number) => {
    if (!diffMode) return true;
    const l = getLine(text, starts, line);
    return l.startsWith("+") && !l.startsWith("+++");
  };

  for (const pat of SECRET_PATTERNS) {
    pat.re.lastIndex = 0;
    for (const m of text.matchAll(pat.re)) {
      const value = (pat.group ? m[pat.group] : m[0]) ?? m[0];
      if (pat.id.startsWith("generic") && isPlaceholder(value)) continue;
      if (pat.id === "generic-secret-assignment" && shannonEntropy(value) < 2.5) continue;
      const offset = (m.index ?? 0) + (pat.group ? m[0].indexOf(value) : 0);
      const { line, column } = offsetToLineCol(starts, offset);
      if (!lineAllowed(line)) continue;
      const key = `${line}:${value}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push({
        ruleId: `secret/${pat.id}`,
        title: pat.provider,
        severity: pat.severity,
        line,
        column,
        snippet: truncate(getLine(text, starts, line).trim().replace(value, mask(value))),
        message: `Possible ${pat.provider} detected (${mask(value)}).`,
        fix: "Revoke and rotate this credential, remove it from history (git filter-repo / BFG), and load it from a secrets manager or environment variable at runtime.",
        cwe: "CWE-798",
        category: "secret",
      });
    }
  }

  for (const m of text.matchAll(CLIENT_PREFIX_RE)) {
    const [, prefix, name, rawVal] = m;
    if (!SENSITIVE_NAME_RE.test(name)) continue;
    const { line, column } = offsetToLineCol(starts, m.index ?? 0);
    if (!lineAllowed(line)) continue;
    findings.push({
      ruleId: "secret/client-bundle-leak",
      title: "Secret exposed via client-side env prefix",
      severity: "high",
      line,
      column,
      snippet: truncate(`${prefix}${name}=${mask(rawVal.trim().replace(/^["']|["']$/g, ""))}`),
      message: `${prefix}* variables are inlined into the public JavaScript bundle. "${name}" looks server-only.`,
      fix: `Rename without the ${prefix} prefix and only read it in server code (API routes, server actions, edge functions).`,
      cwe: "CWE-200",
      category: "secret",
    });
  }

  if (entropy) {
    const tokenRe = /["'`=:\s]([A-Za-z0-9+/_\-]{32,}={0,2})(?=["'`\s,;]|$)/gm;
    for (const m of text.matchAll(tokenRe)) {
      const value = m[1];
      if (/^[a-f0-9]{32,}$/i.test(value) && value.length in { 32: 1, 40: 1, 64: 1 }) continue; // likely hashes / commit SHAs
      if (/^[A-Za-z]+$/.test(value) || /^\d+$/.test(value)) continue;
      const h = shannonEntropy(value);
      if (h < 4.5) continue;
      const offset = (m.index ?? 0) + 1;
      const { line, column } = offsetToLineCol(starts, offset);
      if (!lineAllowed(line)) continue;
      if ([...seen].some((k) => k.startsWith(`${line}:`))) continue;
      const lineText = getLine(text, starts, line);
      if (/integrity|sha512-|sha384-|sha256-|"resolved"|checksum/i.test(lineText)) continue;
      seen.add(`${line}:${value}`);
      findings.push({
        ruleId: "secret/high-entropy-string",
        title: "High-entropy string",
        severity: "low",
        line,
        column,
        snippet: truncate(lineText.trim().replace(value, mask(value))),
        message: `Random-looking string (Shannon entropy ${h.toFixed(2)} bits/char) may be a credential.`,
        fix: "If this is a credential, move it to a secrets manager and rotate it.",
        cwe: "CWE-798",
        category: "secret",
      });
    }
  }

  return findings;
}

export function looksLikeDiff(text: string): boolean {
  return /^diff --git |^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@/m.test(text);
}
