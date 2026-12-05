"use client";

import { useMemo, useState } from "react";
import { analyzeJwt, crackWeakSecret, decodeJwt, signHmacJwt, verifyJwt, WEAK_HMAC_SECRETS } from "@openhunt/rules-core";
import { FindingsList } from "@/components/Findings";
import { CoffeeBanner } from "@/components/Promo";
import { Badge, Button, Card, CopyButton, ErrorNote, Label, Note, Select, Spinner, Tabs, TextArea, cx } from "@/components/ui";
import { EXAMPLES } from "@/lib/examples";
import { useHandoff } from "@/lib/use-handoff";

const CLAIM_HINTS: Record<string, string> = {
  iss: "Issuer",
  sub: "Subject",
  aud: "Audience",
  exp: "Expires",
  nbf: "Not before",
  iat: "Issued at",
  jti: "Token ID",
  scope: "Scopes",
  azp: "Authorized party",
};

function fmtClaim(k: string, v: unknown) {
  if ((k === "exp" || k === "iat" || k === "nbf" || k === "auth_time") && typeof v === "number") {
    const d = new Date(v * 1000);
    const delta = Math.round((v * 1000 - Date.now()) / 60000);
    return `${d.toISOString()} (${delta >= 0 ? "in " : ""}${Math.abs(delta) > 2880 ? Math.round(Math.abs(delta) / 1440) + "d" : Math.abs(delta) > 120 ? Math.round(Math.abs(delta) / 60) + "h" : Math.abs(delta) + "m"}${delta < 0 ? " ago" : ""})`;
  }
  return null;
}

export default function JwtStudio() {
  const [mode, setMode] = useState<"decode" | "craft">("decode");
  const [token, setToken] = useState("");
  const [key, setKey] = useState("");
  const [verify, setVerify] = useState<null | boolean | string>(null);
  const [crack, setCrack] = useState<null | string | false>(null);
  const [busy, setBusy] = useState(false);

  useHandoff("jwt-studio", (h) => h.text && setToken(h.text.trim()));

  const decoded = useMemo(() => {
    if (!token.trim()) return null;
    try {
      const d = decodeJwt(token);
      return { d, findings: analyzeJwt(d), error: "" };
    } catch (e) {
      return { d: null, findings: [], error: (e as Error).message };
    }
  }, [token]);

  const alg = String(decoded?.d?.header.alg ?? "");
  const parts = token.trim().replace(/^Bearer\s+/i, "").split(".");

  return (
    <div className="space-y-6">
      <Tabs
        value={mode}
        onChange={setMode}
        items={[
          { id: "decode", label: "Decode & verify" },
          { id: "craft", label: "Craft test token" },
        ]}
      />
      {mode === "decode" ? (
        <>
          <div>
            <Label
              hint={
                <button className="underline underline-offset-2" onClick={() => setToken(EXAMPLES.jwt.content)}>
                  Load example
                </button>
              }
            >
              Token
            </Label>
            <TextArea
              rows={4}
              value={token}
              onChange={(e) => {
                setToken(e.target.value);
                setVerify(null);
                setCrack(null);
              }}
              placeholder="eyJhbGciOi…"
              className="break-all"
            />
            {parts.length === 3 && (
              <div className="mt-2 break-all mono text-[12px] leading-relaxed">
                <span className="text-crit">{parts[0]}</span>.<span className="text-[#7c3aed]">{parts[1]}</span>.<span className="text-low">{parts[2]}</span>
              </div>
            )}
          </div>
          {decoded?.error && <ErrorNote>{decoded.error}</ErrorNote>}
          {decoded?.d && (
            <>
              <div className="grid gap-6 lg:grid-cols-2">
                <Card title={<span className="text-crit">Header</span>} actions={<Badge>{alg || "no alg"}</Badge>}>
                  <pre className="overflow-auto p-4 mono text-[12.5px]">{JSON.stringify(decoded.d.header, null, 2)}</pre>
                </Card>
                <Card title={<span className="text-[#7c3aed]">Payload</span>} actions={<CopyButton text={JSON.stringify(decoded.d.payload, null, 2)} />}>
                  <div className="divide-y divide-line">
                    {Object.entries(decoded.d.payload).map(([k, v]) => (
                      <div key={k} className="grid grid-cols-[120px_1fr] gap-3 px-4 py-2 text-[12.5px]">
                        <div>
                          <div className="mono font-medium">{k}</div>
                          {CLAIM_HINTS[k] && <div className="text-[10px] text-ink-3">{CLAIM_HINTS[k]}</div>}
                        </div>
                        <div className="min-w-0 break-words mono">
                          {typeof v === "string" ? v : JSON.stringify(v)}
                          {fmtClaim(k, v) && <div className="text-[11px] text-ink-3">{fmtClaim(k, v)}</div>}
                        </div>
                      </div>
                    ))}
                  </div>
                </Card>
              </div>
              <FindingsList findings={decoded.findings} emptyText="No structural issues." />
              <Card title="Verify signature (Web Crypto, local)">
                <div className="space-y-3 p-4">
                  <Label hint={alg.startsWith("HS") ? "HMAC secret" : "SPKI PEM public key or JWK"}>Key</Label>
                  <TextArea rows={alg.startsWith("HS") ? 2 : 5} value={key} onChange={(e) => setKey(e.target.value)} placeholder={alg.startsWith("HS") ? "your-256-bit-secret" : "-----BEGIN PUBLIC KEY-----\n…"} />
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      variant="primary"
                      disabled={!key}
                      onClick={async () => {
                        try {
                          setVerify(await verifyJwt(token, key));
                        } catch (e) {
                          setVerify((e as Error).message);
                        }
                      }}
                    >
                      Verify
                    </Button>
                    {alg.startsWith("HS") && (
                      <Button
                        disabled={busy}
                        onClick={async () => {
                          setBusy(true);
                          setCrack((await crackWeakSecret(token)) ?? false);
                          setBusy(false);
                        }}
                      >
                        {busy && <Spinner />} Test {WEAK_HMAC_SECRETS.length} weak secrets
                      </Button>
                    )}
                    {verify !== null && (
                      <span className={cx("text-sm font-medium", verify === true ? "text-signal" : "text-crit")}>
                        {verify === true ? "✓ Signature valid" : verify === false ? "✗ Signature invalid" : verify}
                      </span>
                    )}
                    {crack !== null && (
                      <span className={cx("text-sm font-medium", crack ? "text-crit" : "text-signal")}>
                        {crack ? `⚠ Signed with weak secret "${crack}", tokens can be forged` : "No weak secret matched"}
                      </span>
                    )}
                  </div>
                </div>
              </Card>
              <CoffeeBanner />
            </>
          )}
        </>
      ) : (
        <Crafter seed={decoded?.d ?? null} />
      )}
    </div>
  );
}

function Crafter({ seed }: { seed: { header: Record<string, unknown>; payload: Record<string, unknown> } | null }) {
  const now = Math.floor(Date.now() / 1000);
  const [alg, setAlg] = useState(String(seed?.header.alg ?? "HS256"));
  const [payload, setPayload] = useState(JSON.stringify(seed?.payload ?? { sub: "test-user", role: "user", iat: now, exp: now + 3600 }, null, 2));
  const [secret, setSecret] = useState("");
  const [out, setOut] = useState("");
  const [err, setErr] = useState("");

  const craft = async () => {
    setErr("");
    try {
      setOut(await signHmacJwt({ ...(seed?.header ?? {}), alg, typ: "JWT" }, JSON.parse(payload), secret));
    } catch (e) {
      setErr((e as Error).message);
    }
  };

  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <div className="space-y-4">
        <Note>For testing your own systems only. Common tests: alg=none, payload tampering with a known/weak secret, and expired-token acceptance.</Note>
        <div>
          <Label>Algorithm</Label>
          <Select value={alg} onChange={(e) => setAlg(e.target.value)}>
            <option>HS256</option>
            <option>HS384</option>
            <option>HS512</option>
            <option value="none">none (unsigned)</option>
          </Select>
        </div>
        <div>
          <Label>Payload (JSON)</Label>
          <TextArea rows={10} value={payload} onChange={(e) => setPayload(e.target.value)} />
        </div>
        {alg !== "none" && (
          <div>
            <Label>HMAC secret</Label>
            <TextArea rows={2} value={secret} onChange={(e) => setSecret(e.target.value)} />
          </div>
        )}
        <Button variant="primary" onClick={craft}>
          Sign token
        </Button>
        {err && <ErrorNote>{err}</ErrorNote>}
      </div>
      <Card title="Token" actions={out && <CopyButton text={out} />}>
        <pre className="min-h-40 whitespace-pre-wrap break-all p-4 mono text-[12.5px]">{out || "-"}</pre>
      </Card>
    </div>
  );
}
