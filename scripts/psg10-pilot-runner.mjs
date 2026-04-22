import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import readline from "node:readline/promises";
import { randomUUID } from "node:crypto";
import crypto from "node:crypto";
const WebSocketCtor = globalThis.WebSocket;

const RUNTIME_URL =
  process.env.ASSISTANT_RUNTIME_URL ??
  process.env.OPENCLAW_URL ??
  "ws://127.0.0.1:18789";
const RUNTIME_TOKEN =
  process.env.ASSISTANT_RUNTIME_TOKEN ??
  process.env.OPENCLAW_TOKEN ??
  "";
const AGENT_ID =
  process.env.ASSISTANT_AGENT_ID ??
  process.env.OPENCLAW_AGENT ??
  "psg-sop";

const DEFAULT_SCENARIOS_DIR = "~/openclaw-workspaces/psg-sop-assistant/pilots/scenarios";
const DEFAULT_LOG_DIR = "~/openclaw-workspaces/psg-sop-assistant/memory";

const SEND_TIMEOUT_MS = 120_000;
const RPC_TIMEOUT_MS = 30_000;

function expandHome(p) {
  if (!p) return p;
  if (p === "~") return os.homedir();
  if (p.startsWith("~/")) return path.join(os.homedir(), p.slice(2));
  return p;
}

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (!token) continue;
    if (!token.startsWith("--")) {
      args._.push(token);
      continue;
    }
    const key = token.slice(2);
    const next = argv[i + 1];
    if (!next || next.startsWith("--")) {
      args[key] = true;
      continue;
    }
    args[key] = next;
    i++;
  }
  return args;
}

function printHelp() {
  process.stdout.write(
    [
      "PSG-10 pilot runner (CLI-assisted, stateful runtime session driver)",
      "",
      "Usage:",
      "  node ./scripts/psg10-pilot-runner.mjs --scenarios-dir <dir>",
      "",
      "Required env (one of each pair):",
      "  ASSISTANT_RUNTIME_URL   (or OPENCLAW_URL)   default: ws://127.0.0.1:18789",
      "  ASSISTANT_RUNTIME_TOKEN (or OPENCLAW_TOKEN)",
      "",
      "Optional env:",
      "  ASSISTANT_AGENT_ID (or OPENCLAW_AGENT) default: psg-sop",
      "",
      "Options:",
      "  --scenarios-dir <dir>   default: ~/openclaw-workspaces/psg-sop-assistant/pilots/scenarios",
      "  --log-dir <dir>         default: ~/openclaw-workspaces/psg-sop-assistant/memory",
      "  --log-file <file>",
      "  --run-id <id>",
      "  --single <text>         send one message and exit (no scenarios)",
      "  --help",
      "",
      "Interactive commands while running a scenario:",
      "  /pass  mark scenario PASS and continue",
      "  /fail  mark scenario FAIL and continue",
      "  /next  mark scenario pending and continue",
      "",
    ].join("\n"),
  );
}

function nowDateStamp() {
  const d = new Date();
  const yyyy = String(d.getFullYear());
  const mm = String(d.getMonth() + 1).padStart(2, "0");
  const dd = String(d.getDate()).padStart(2, "0");
  return `${yyyy}-${mm}-${dd}`;
}

function fmtDuration(ms) {
  if (ms < 1000) return `${ms}ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)}s`;
  const m = Math.floor(ms / 60_000);
  const s = ((ms % 60_000) / 1000).toFixed(1);
  return `${m}m ${s}s`;
}

function timingBlock(t0, t1) {
  const sentAt = new Date(t0).toISOString();
  const receivedAt = new Date(t1).toISOString();
  const latencyMs = t1 - t0;
  return `- sentAt: \`${sentAt}\`  receivedAt: \`${receivedAt}\`  latency: \`${fmtDuration(latencyMs)}\``;
}

function listScenarioFiles(dir) {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  const files = entries
    .filter((e) => e.isFile())
    .map((e) => e.name)
    .filter((name) => name.toLowerCase().includes("scenario"))
    .filter((name) => name.endsWith(".md") || name.endsWith(".txt"))
    .sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  return files.map((name) => path.join(dir, name));
}

function stringifyRuntimeValue(value) {
  if (typeof value === "string") return value;
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

function formatRuntimeContentBlock(block) {
  if (!block || typeof block !== "object") return "";

  if (block.type === "text") {
    return typeof block.text === "string" ? block.text : "";
  }

  if (block.type === "tool_use") {
    const header = `[[tool_use${block.name ? ` ${block.name}` : ""}${block.id ? ` id=${block.id}` : ""}]]`;
    const input = block.input !== undefined ? stringifyRuntimeValue(block.input) : "";
    return input ? `${header}\n${input}` : header;
  }

  if (block.type === "tool_result") {
    const header = `[[tool_result${block.id ? ` id=${block.id}` : ""}]]`;
    const content = block.content !== undefined ? stringifyRuntimeValue(block.content) : "";
    return content ? `${header}\n${content}` : header;
  }

  return stringifyRuntimeValue(block);
}

function getTextFromRuntimeMessage(message) {
  const blocks = Array.isArray(message?.content) ? message.content : [];
  return blocks
    .map((block) => formatRuntimeContentBlock(block))
    .map((text) => text.trim())
    .filter(Boolean)
    .join("\n\n")
    .trim();
}

/* ── OpenClaw device-identity helpers ── */

function loadDeviceIdentity() {
  const devicePath = path.join(os.homedir(), ".openclaw", "identity", "device.json");
  const authPath = path.join(os.homedir(), ".openclaw", "identity", "device-auth.json");
  if (!fs.existsSync(devicePath) || !fs.existsSync(authPath)) return null;
  try {
    const device = JSON.parse(fs.readFileSync(devicePath, "utf8"));
    const auth = JSON.parse(fs.readFileSync(authPath, "utf8"));
    return { device, auth };
  } catch {
    return null;
  }
}

function extractRawPublicKey(publicKeyPem) {
  const base64 = publicKeyPem
    .replace(/-----BEGIN PUBLIC KEY-----/, "")
    .replace(/-----END PUBLIC KEY-----/, "")
    .replace(/\s/g, "");
  const der = Buffer.from(base64, "base64");
  // Ed25519 SPKI: 12-byte prefix + 32-byte raw key
  return der.slice(-32);
}

function buildDeviceAuthPayloadV3({
  deviceId,
  clientId,
  clientMode,
  role,
  scopes,
  signedAtMs,
  token,
  nonce,
  platform,
  deviceFamily,
}) {
  const scopesStr = scopes.join(",");
  return [
    "v3",
    deviceId,
    clientId,
    clientMode,
    role,
    scopesStr,
    String(signedAtMs),
    token ?? "",
    nonce,
    platform ?? "",
    deviceFamily ?? "",
  ].join("|");
}

function signDevicePayload(privateKeyPem, payload) {
  const key = crypto.createPrivateKey(privateKeyPem);
  const sig = crypto.sign(null, Buffer.from(payload, "utf8"), key);
  return sig.toString("base64url");
}

class RuntimeClient {
  constructor({ url, token }) {
    this.url = url;
    this.token = token;
    this.ws = null;
    this.ready = false;
    this.rpcId = 1;
    this.pending = new Map();
    this.sessionSubscribers = new Map();
  }

  connect() {
    return new Promise((resolve, reject) => {
      if (!WebSocketCtor) {
        reject(new Error("Missing global WebSocket (requires Node.js 18+)."));
        return;
      }

      const ws = new WebSocketCtor(this.url);
      this.ws = ws;

      const fail = (err) => {
        try {
          ws.close();
        } catch {}
        reject(err);
      };

      ws.addEventListener("open", () => {
        // wait for connect.challenge
      });

      ws.addEventListener("message", (event) => {
        let frame;
        try {
          frame = JSON.parse(String(event.data));
        } catch {
          return;
        }

        if (frame.type === "event" && frame.event === "connect.challenge") {
          const nonce = frame.payload?.nonce ?? "";
          const deviceIdentity = loadDeviceIdentity();
          const clientId = "openclaw-tui";
          const clientMode = "cli";
          const role = "operator";
          const scopes = ["operator.admin"];
          const platform = "node";

          // If device identity is loaded, try to reuse an existing paired identity
          // by matching the clientId/clientMode from the paired device record.
          let effectiveClientId = clientId;
          let effectiveClientMode = clientMode;
          const pairedPath = path.join(os.homedir(), ".openclaw", "devices", "paired.json");
          let pairedIdentity = null;
          if (fs.existsSync(pairedPath)) {
            try {
              const paired = JSON.parse(fs.readFileSync(pairedPath, "utf8"));
              for (const [, record] of Object.entries(paired)) {
                if (record.deviceId === deviceIdentity?.device?.deviceId) {
                  pairedIdentity = record;
                  break;
                }
              }
            } catch {}
          }
          if (pairedIdentity) {
            effectiveClientId = pairedIdentity.clientId ?? effectiveClientId;
            effectiveClientMode = pairedIdentity.clientMode ?? effectiveClientMode;
          }

          const connectParams = {
            role,
            auth: { token: this.token },
            client: {
              id: effectiveClientId,
              displayName: "psg-pilot-runner",
              version: "1.0.0",
              platform,
              mode: effectiveClientMode,
            },
            scopes,
            minProtocol: 3,
            maxProtocol: 3,
          };

          if (deviceIdentity) {
            const { device, auth } = deviceIdentity;
            const rawPublicKey = extractRawPublicKey(device.publicKeyPem);
            // Prefer the token from the paired device record (rotated by server)
            // over the stale token in device-auth.json.
            const pairedToken = pairedIdentity?.tokens?.operator?.token;
            const deviceToken = pairedToken ?? auth.tokens?.operator?.token ?? this.token;
            const signedAtMs = Date.now();

            const payload = buildDeviceAuthPayloadV3({
              deviceId: device.deviceId,
              clientId: effectiveClientId,
              clientMode: effectiveClientMode,
              role,
              scopes,
              signedAtMs,
              token: deviceToken,
              nonce,
              platform,
              deviceFamily: "",
            });

            const signature = signDevicePayload(device.privateKeyPem, payload);

            connectParams.auth = { token: deviceToken };
            connectParams.device = {
              id: device.deviceId,
              publicKey: rawPublicKey.toString("base64url"),
              signature,
              signedAt: signedAtMs,
              nonce,
            };
          }

          this.rpc("connect", connectParams)
            .then(() => {
              this.ready = true;
              resolve();
            })
            .catch(fail);
          return;
        }

        if (frame.type === "res") {
          const p = this.pending.get(frame.id);
          if (!p) return;
          this.pending.delete(frame.id);
          clearTimeout(p.timer);
          if (frame.ok) p.resolve(frame.payload);
          else p.reject(new Error(frame.error?.message ?? "RPC failed"));
          return;
        }

        if (frame.type === "event" && frame.event === "session.message") {
          const payload = frame.payload;
          const sessionKey = payload?.sessionKey;
          const msg = payload?.message;
          if (!sessionKey || !msg) return;
          if (msg.role !== "assistant") return;
          const subs = this.sessionSubscribers.get(sessionKey);
          if (!subs || subs.length === 0) return;
          const next = subs.shift();
          if (!next) return;
          clearTimeout(next.timer);
          if (msg.stopReason === "error") next.reject(new Error(msg.errorMessage ?? "Agent run failed"));
          else next.resolve(payload);
        }
      });

      ws.addEventListener("error", () => fail(new Error("Assistant runtime connection error")));
      ws.addEventListener("close", () => {
        this.ready = false;
        for (const [, p] of this.pending) {
          clearTimeout(p.timer);
          p.reject(new Error("Assistant runtime connection closed"));
        }
        this.pending.clear();
      });
    });
  }

  rpc(method, params) {
    if (!this.ws) return Promise.reject(new Error("Not connected"));
    const id = String(this.rpcId++);
    const frame = { type: "req", id, method, params };
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`RPC timeout: ${method}`));
      }, RPC_TIMEOUT_MS);
      this.pending.set(id, { resolve, reject, timer });
      this.ws.send(JSON.stringify(frame));
    });
  }

  async send({ sessionKey, message, idempotencyKey, timeoutMs }) {
    if (!this.ready) throw new Error("Assistant runtime not connected");
    await this.rpc("sessions.messages.subscribe", { key: sessionKey });

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const subs = this.sessionSubscribers.get(sessionKey) ?? [];
        const idx = subs.findIndex((s) => s.resolve === resolve);
        if (idx !== -1) subs.splice(idx, 1);
        reject(new Error("Agent response timeout"));
      }, timeoutMs ?? SEND_TIMEOUT_MS);

      const subs = this.sessionSubscribers.get(sessionKey) ?? [];
      subs.push({ resolve, reject, timer });
      this.sessionSubscribers.set(sessionKey, subs);

      this.rpc("chat.send", { sessionKey, message, idempotencyKey, ...(timeoutMs ? { timeoutMs } : {}) }).catch(
        (err) => {
          clearTimeout(timer);
          const subs2 = this.sessionSubscribers.get(sessionKey) ?? [];
          const idx = subs2.findIndex((s) => s.resolve === resolve);
          if (idx !== -1) subs2.splice(idx, 1);
          reject(err);
        },
      );
    });
  }

  destroy() {
    try {
      this.ws?.close();
    } catch {}
  }
}

async function main() {
  const args = parseArgs(process.argv.slice(2));

  if (args.help || args["help"] || args._.includes("--help")) {
    printHelp();
    return;
  }

  const scenariosDir = expandHome(args["scenarios-dir"] ?? DEFAULT_SCENARIOS_DIR);
  const logDir = expandHome(args["log-dir"] ?? DEFAULT_LOG_DIR);
  const dateStamp = nowDateStamp();
  const runId = args["run-id"] ?? randomUUID();
  const logPath = expandHome(args["log-file"] ?? path.join(logDir, `pilot-${dateStamp}.md`));

  if (!RUNTIME_TOKEN) {
    throw new Error("Missing ASSISTANT_RUNTIME_TOKEN (or OPENCLAW_TOKEN).");
  }

  if (typeof args.single === "string") {
    const client = new RuntimeClient({ url: RUNTIME_URL, token: RUNTIME_TOKEN });
    await client.connect();
    const sessionKey = `agent:${AGENT_ID}:pilot:${dateStamp}:${runId}:single`;
    const t0 = Date.now();
    const assistant = await client.send({
      sessionKey,
      message: args.single,
      idempotencyKey: randomUUID(),
      timeoutMs: 60_000,
    });
    const t1 = Date.now();
    const assistantText = getTextFromRuntimeMessage(assistant?.message);
    process.stdout.write(`${assistantText}\n`);
    process.stderr.write(`[single] latency: ${fmtDuration(t1 - t0)}\n`);
    client.destroy();
    return;
  }

  if (!fs.existsSync(scenariosDir)) {
    throw new Error(`Scenarios dir not found: ${scenariosDir} (pass --scenarios-dir)`);
  }

  fs.mkdirSync(path.dirname(logPath), { recursive: true });

  const scenarioFiles = listScenarioFiles(scenariosDir);
  if (scenarioFiles.length === 0) {
    throw new Error(`No scenario files found in ${scenariosDir}`);
  }

  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });

  const client = new RuntimeClient({ url: RUNTIME_URL, token: RUNTIME_TOKEN });
  await client.connect();

  const runStartMs = Date.now();
  const runStartIso = new Date(runStartMs).toISOString();

  fs.appendFileSync(
    logPath,
    [
      `# PSG-10 Pilot Run (${dateStamp})`,
      ``,
      `- runId: \`${runId}\``,
      `- agent: \`${AGENT_ID}\``,
      `- runtime: \`${RUNTIME_URL}\``,
      `- scenariosDir: \`${scenariosDir}\``,
      `- runStart: \`${runStartIso}\``,
      ``,
      `## Results`,
      ``,
    ].join("\n") + "\n",
  );

  for (const scenarioPath of scenarioFiles) {
    const scenarioName = path.basename(scenarioPath);
    const scenarioText = fs.readFileSync(scenarioPath, "utf8").trim();
    const sessionKey = `agent:${AGENT_ID}:pilot:${dateStamp}:${runId}:${scenarioName}`;

    fs.appendFileSync(logPath, `### ${scenarioName}\n\n`);
    fs.appendFileSync(logPath, `- opener file: \`${scenarioPath}\`\n`);
    fs.appendFileSync(logPath, `- sessionKey: \`${sessionKey}\`\n\n`);

    const t0 = Date.now();
    const assistant = await client.send({
      sessionKey,
      message: scenarioText,
      idempotencyKey: randomUUID(),
    });
    const t1 = Date.now();
    const assistantText = getTextFromRuntimeMessage(assistant?.message);
    fs.appendFileSync(logPath, `**Assistant:**\n\n\`\`\`\n${assistantText}\n\`\`\`\n\n`);
    fs.appendFileSync(logPath, `${timingBlock(t0, t1)}\n\n`);

    while (true) {
      const reply = (await rl.question("reply (/next, /fail, /pass): ")).trim();

      if (reply === "/next") {
        fs.appendFileSync(logPath, `- status: pending\n\n`);
        break;
      }
      if (reply === "/pass") {
        fs.appendFileSync(logPath, `- status: PASS\n\n`);
        break;
      }
      if (reply === "/fail") {
        fs.appendFileSync(logPath, `- status: FAIL\n\n`);
        break;
      }
      if (!reply) continue;

      const rt0 = Date.now();
      const nextAssistant = await client.send({
        sessionKey,
        message: reply,
        idempotencyKey: randomUUID(),
      });
      const rt1 = Date.now();
      const nextText = getTextFromRuntimeMessage(nextAssistant?.message);
      fs.appendFileSync(logPath, `**User:** ${reply}\n\n**Assistant:**\n\n\`\`\`\n${nextText}\n\`\`\`\n\n`);
      fs.appendFileSync(logPath, `${timingBlock(rt0, rt1)}\n\n`);
    }
  }

  rl.close();
  client.destroy();

  process.stdout.write(`\nDone. Pilot log written to: ${logPath}\n`);
}

main().catch((err) => {
  process.stderr.write(`${err instanceof Error ? err.stack ?? err.message : String(err)}\n`);
  process.exitCode = 1;
});
