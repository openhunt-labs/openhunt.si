import pkg from "../package.json";

export const SITE = {
  name: "OpenHunt",
  domain: "openhunt.si",
  url: process.env.NEXT_PUBLIC_SITE_URL ?? "https://openhunt.si",
  tagline: "Zero Retention AI Security Workbench",
  description:
    "Audit code, lockfiles, MCP configs, JWTs, .emls and IOCs locally in your browser, plus hands-on AI & code security labs. Zero uploads. Zero accounts. Zero tracking.",
  author: "Prashant Dangi",
  twitterHandle: "prashantdangii",
  twitter: "https://x.com/prashantdangii",
  github: process.env.NEXT_PUBLIC_GITHUB_URL ?? "https://github.com/openhunt-labs",
  coffee: process.env.NEXT_PUBLIC_BMC_URL ?? "https://buymeacoffee.com/prashantdangi",
  sponsorEmail: process.env.NEXT_PUBLIC_SPONSOR_EMAIL ?? "sponsor@openhunt.si",
  version: `v${pkg.version.split(".").slice(0, 2).join(".")}`,
  contactEmail: process.env.NEXT_PUBLIC_CONTACT_EMAIL ?? "admin@openhunt.si",
  /** Optional POST endpoint for the agent waitlist (JSON body). Falls back to mailto when unset. */
  waitlistEndpoint: process.env.NEXT_PUBLIC_WAITLIST_ENDPOINT ?? "",
  /** Optional public analytics dashboard link shown on /sponsor. */
  statsUrl: process.env.NEXT_PUBLIC_STATS_URL ?? "",
};
