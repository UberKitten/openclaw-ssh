import { readFileSync, existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { Type } from "@sinclair/typebox";
import { Client, type ConnectConfig, type ClientChannel } from "ssh2";
import SSHConfig from "ssh-config";

// =============================================================================
// Types
// =============================================================================

interface SSHSession {
  host: string;
  channel: ClientChannel;
  stdout: string;
  stderr: string;
  startTime: number;
  status: "running" | "done" | "failed";
  exitCode?: number;
  timeoutTimer?: NodeJS.Timeout;
  ttlTimer?: NodeJS.Timeout;
  client: Client;  // Keep reference to prevent GC
}

interface PooledConnection {
  client: Client;
  key: string;
  lastUsed: number;
  idleTimer?: NodeJS.Timeout;
}

interface ResolvedHost {
  hostname: string;
  port: number;
  user: string;
  identityFile?: string;
  identitiesOnly?: boolean;
}

interface ToolContext {
  sessionKey?: string;
  messageChannel?: string;
  agentId?: string;
}

// =============================================================================
// Constants
// =============================================================================

const MAX_CONNECTIONS = 10;
const IDLE_TIMEOUT_MS = 5 * 60 * 1000; // 5 minutes
const SESSION_TTL_MS = 10 * 60 * 1000; // 10 minutes after completion

// =============================================================================
// Connection Pool & Session Management
// =============================================================================

const connectionPool = new Map<string, PooledConnection>();
const sshSessions = new Map<string, SSHSession>();
let sshConfig: ReturnType<typeof SSHConfig.parse> | null = null;
let sshConfigMtime: number = 0;

function loadSSHConfig(): ReturnType<typeof SSHConfig.parse> {
  const configPath = join(homedir(), ".ssh", "config");
  if (existsSync(configPath)) {
    const { statSync } = require("node:fs");
    const mtime = statSync(configPath).mtimeMs;
    if (sshConfig && mtime === sshConfigMtime) return sshConfig;
    const content = readFileSync(configPath, "utf-8");
    sshConfig = SSHConfig.parse(content);
    sshConfigMtime = mtime;
  } else if (!sshConfig) {
    sshConfig = SSHConfig.parse("");
  }
  return sshConfig;
}

function resolveHost(host: string, userOverride?: string): ResolvedHost {
  const config = loadSSHConfig();
  const computed = config.compute(host);
  
  // Parse user@hostname format
  let parsedUser: string | undefined;
  let parsedHost = host;
  if (host.includes("@")) {
    const parts = host.split("@");
    parsedUser = parts[0];
    parsedHost = parts[1];
  }
  
  const resolved: ResolvedHost = {
    hostname: computed.HostName || parsedHost,
    port: computed.Port ? parseInt(computed.Port, 10) : 22,
    user: userOverride || parsedUser || computed.User || process.env.USER || "root",
    identityFile: Array.isArray(computed.IdentityFile) ? computed.IdentityFile[0] : computed.IdentityFile,
    identitiesOnly: computed.IdentitiesOnly?.toLowerCase() === "yes",
  };
  
  return resolved;
}

function getConnectionKey(resolved: ResolvedHost): string {
  return `${resolved.user}@${resolved.hostname}:${resolved.port}`;
}

function evictOldestIdle(): void {
  let oldest: PooledConnection | null = null;
  let oldestKey: string | null = null;
  
  for (const [key, conn] of connectionPool) {
    if (!oldest || conn.lastUsed < oldest.lastUsed) {
      oldest = conn;
      oldestKey = key;
    }
  }
  
  if (oldestKey && oldest) {
    if (oldest.idleTimer) clearTimeout(oldest.idleTimer);
    oldest.client.end();
    connectionPool.delete(oldestKey);
  }
}

function resetIdleTimer(conn: PooledConnection): void {
  if (conn.idleTimer) clearTimeout(conn.idleTimer);
  
  conn.idleTimer = setTimeout(() => {
    conn.client.end();
    connectionPool.delete(conn.key);
  }, IDLE_TIMEOUT_MS);
}

function scheduleSessionEviction(sessionId: string, session: SSHSession): void {
  if (session.ttlTimer) clearTimeout(session.ttlTimer);
  session.ttlTimer = setTimeout(() => {
    sshSessions.delete(sessionId);
  }, SESSION_TTL_MS);
}

async function getConnection(
  host: string,
  userOverride?: string,
  logger?: { info: (msg: string) => void; error: (msg: string) => void; debug: (msg: string) => void }
): Promise<{ client: Client; resolved: ResolvedHost }> {
  const resolved = resolveHost(host, userOverride);
  const key = getConnectionKey(resolved);
  
  // Check for existing connection
  const existing = connectionPool.get(key);
  if (existing) {
    // Verify connection is still alive
    // ssh2 Client has _sock property when connected
    if ((existing.client as any)._sock && !(existing.client as any)._sock.destroyed) {
      existing.lastUsed = Date.now();
      resetIdleTimer(existing);
      logger?.debug(`[openclaw-ssh] reusing connection to ${key}`);
      return { client: existing.client, resolved };
    } else {
      // Connection dead, remove it
      if (existing.idleTimer) clearTimeout(existing.idleTimer);
      connectionPool.delete(key);
    }
  }
  
  // Evict if at max
  if (connectionPool.size >= MAX_CONNECTIONS) {
    evictOldestIdle();
  }
  
  // Create new connection
  const client = new Client();
  
  return new Promise((resolve, reject) => {
    const connectConfig: ConnectConfig = {
      host: resolved.hostname,
      port: resolved.port,
      username: resolved.user,
    };
    
    // When IdentitiesOnly is set, try to use the specific key file directly
    // This avoids "too many auth failures" when agent has many keys
    logger?.debug(`[openclaw-ssh] identitiesOnly=${resolved.identitiesOnly} identityFile=${resolved.identityFile} for ${key}`);
    if (resolved.identitiesOnly && resolved.identityFile) {
      let keyPath = resolved.identityFile.replace(/^~/, homedir());
      if (keyPath.endsWith(".pub")) keyPath = keyPath.slice(0, -4);
      if (existsSync(keyPath)) {
        try {
          const keyData = readFileSync(keyPath);
          if (keyData.toString("utf8", 0, 40).includes("PRIVATE KEY")) {
            connectConfig.privateKey = keyData;
          }
        } catch {
          // Fall through to filtered agent
        }
      }
      // If no private key on disk but we have a .pub file, use a filtered agent
      // that only offers the matching key from the SSH agent
      if (!connectConfig.privateKey && process.env.SSH_AUTH_SOCK) {
        let pubPath = resolved.identityFile.replace(/^~/, homedir());
        if (!pubPath.endsWith(".pub")) pubPath += ".pub";
        if (existsSync(pubPath)) {
          try {
            const pubKeyStr = readFileSync(pubPath, "utf8").trim();
            const parts = pubKeyStr.split(" ");
            const targetB64 = parts[1];
            if (targetB64) {
              // Create a filtered agent that only exposes the matching key
              // Import from the agent module directly to ensure same BaseAgent class
              const agentMod = require(require.resolve("ssh2/lib/agent.js", { paths: [__dirname] }));
              const realAgent = agentMod.createAgent(process.env.SSH_AUTH_SOCK!);
              const filteredAgent = Object.create(realAgent);
              filteredAgent.getIdentities = function(cb: (err: Error | null, keys?: any[]) => void) {
                realAgent.getIdentities((err: Error | null, keys?: any[]) => {
                  if (err || !keys) return cb(err, keys);
                  const matched = keys.filter((k: any) => {
                    const keyBuf = k.getPublicSSH?.();
                    if (Buffer.isBuffer(keyBuf)) {
                      return keyBuf.toString("base64") === targetB64;
                    }
                    return false;
                  });
                  cb(null, matched.length > 0 ? matched : keys);
                });
              };
              connectConfig.agent = filteredAgent;
              logger?.debug(`[openclaw-ssh] using filtered agent for ${key}, target key: ${targetB64.slice(0, 20)}...`);
            }
          } catch {
            // Fall through to unfiltered agent
          }
        }
        if (!connectConfig.agent) {
          connectConfig.agent = process.env.SSH_AUTH_SOCK;
        }
      }
    }

    // Use SSH agent if no private key was set, no agent set yet, and agent is available
    if (!connectConfig.privateKey && !connectConfig.agent && process.env.SSH_AUTH_SOCK) {
      connectConfig.agent = process.env.SSH_AUTH_SOCK;
    }
    
    // Fall back to identity file if no agent and no key yet
    if (!connectConfig.agent && !connectConfig.privateKey && resolved.identityFile) {
      let keyPath = resolved.identityFile.replace(/^~/, homedir());
      if (keyPath.endsWith(".pub")) keyPath = keyPath.slice(0, -4);
      if (existsSync(keyPath)) {
        try {
          const keyData = readFileSync(keyPath);
          if (keyData.toString("utf8", 0, 40).includes("PRIVATE KEY")) {
            connectConfig.privateKey = keyData;
          }
        } catch {
          // Ignore read errors
        }
      }
    }
    
    client.on("ready", () => {
      logger?.debug(`[openclaw-ssh] connected to ${key}`);
      
      const pooled: PooledConnection = {
        client,
        key,
        lastUsed: Date.now(),
      };
      resetIdleTimer(pooled);
      connectionPool.set(key, pooled);
      
      resolve({ client, resolved });
    });
    
    client.on("error", (err) => {
      reject(err);
    });
    
    client.connect(connectConfig);
  });
}

function closeAllConnections(): void {
  for (const [key, conn] of connectionPool) {
    if (conn.idleTimer) clearTimeout(conn.idleTimer);
    conn.client.end();
  }
  connectionPool.clear();
}

function killAllSessions(): void {
  for (const [id, session] of sshSessions) {
    if (session.timeoutTimer) clearTimeout(session.timeoutTimer);
    if (session.ttlTimer) clearTimeout(session.ttlTimer);
    try {
      session.channel.close();
    } catch {
      // Ignore
    }
  }
  sshSessions.clear();
}

// =============================================================================
// Shell Wrapping
// =============================================================================

function wrapCommand(
  command: string | string[],
  shell?: "powershell" | "cmd" | "bash" | "sh",
  workdir?: string,
  profile?: boolean
): { cmd: string; useExec: boolean } {
  // If array, shell-quote each element and join (preserves spaces in args)
  if (Array.isArray(command)) {
    const quoted = command.map((arg, i) => i === 0 ? arg : shellQuote(arg));
    let cmd = quoted.join(" ");
    if (workdir) {
      cmd = `cd ${shellQuote(workdir)} && ${cmd}`;
    }
    return { cmd, useExec: false };
  }
  
  // Build the effective command with workdir, then wrap in shell
  let effective = command;
  
  if (shell === "powershell") {
    // For PowerShell, incorporate workdir into the script before encoding
    if (workdir) {
      effective = `Set-Location ${shellQuotePowershell(workdir)}; ${command}`;
    }
    // Append exit $LASTEXITCODE so native command exit codes propagate correctly
    effective = `${effective}; exit $LASTEXITCODE`;
    const utf16le = Buffer.from(effective, "utf16le");
    const encoded = utf16le.toString("base64");
    const psFlags = ["-NonInteractive"];
    if (!profile) psFlags.push("-NoProfile");
    return { cmd: `powershell ${psFlags.join(" ")} -EncodedCommand ${encoded}`, useExec: false };
  }
  
  if (shell === "cmd") {
    if (workdir) {
      return { cmd: `cmd /c "cd /d ${workdir} && ${command}"`, useExec: false };
    }
    return { cmd: `cmd /c ${command}`, useExec: false };
  }
  
  if (shell === "bash" || shell === "sh") {
    if (workdir) {
      effective = `cd ${shellQuote(workdir)} && ${command}`;
    }
    return { cmd: `${shell} -c ${shellQuote(effective)}`, useExec: false };
  }
  
  // No shell specified — raw command with optional workdir
  let cmd = command;
  if (workdir) {
    cmd = `cd ${shellQuote(workdir)} && ${cmd}`;
  }
  return { cmd, useExec: false };
}

function shellQuote(s: string): string {
  return `'${s.replace(/'/g, "'\\''")}'`;
}

function shellQuotePowershell(s: string): string {
  return `'${s.replace(/'/g, "''")}'`;
}

function filterClixml(text: string): string {
  return text
    .split("\n")
    .filter((line) => !line.startsWith("#< CLIXML") && !line.includes("<Objs Version"))
    .join("\n");
}

// =============================================================================
// Session ID Generation
// =============================================================================

function generateSessionId(host: string): string {
  const suffix = Math.random().toString(36).substring(2, 8);
  return `ssh-${host.replace(/[^a-zA-Z0-9]/g, "-")}-${suffix}`;
}

// =============================================================================
// Plugin Registration
// =============================================================================

export default function register(api: any) {
  const logger = api.logger;

  // -------------------------------------------------------------------------
  // ssh - Execute a command on a remote host
  // -------------------------------------------------------------------------
  api.registerTool((ctx: ToolContext) => ({
    name: "ssh",
    description: `Execute a command on a remote host via SSH. Uses connection pooling for efficiency. Supports PowerShell/cmd/bash shell wrapping and background execution. For long-running native commands on Windows (builds, etc.), prefer shell='cmd'. PowerShell shell mode is best for PS-native commands and avoids escaping issues.`,
    parameters: Type.Object({
      host: Type.String({ description: "SSH config host alias OR user@hostname" }),
      command: Type.Union([
        Type.String({ description: "Command string (passed to remote shell)" }),
        Type.Array(Type.String(), { description: "Command array (exec'd directly, no shell interpretation)" }),
      ], { description: "Command to run" }),
      shell: Type.Optional(Type.Union([
        Type.Literal("powershell"),
        Type.Literal("cmd"),
        Type.Literal("bash"),
        Type.Literal("sh"),
      ], { description: "Shell wrapper: powershell uses EncodedCommand, cmd uses cmd /c, bash/sh use -c" })),
      timeout: Type.Number({ description: "REQUIRED - Hard kill timeout in seconds" }),
      yieldMs: Type.Optional(Type.Number({ description: "Milliseconds before auto-backgrounding (default 10000)" })),
      background: Type.Optional(Type.Boolean({ description: "Return immediately with sessionId" })),
      workdir: Type.Optional(Type.String({ description: "Change to this directory before running" })),
      user: Type.Optional(Type.String({ description: "Override SSH config user" })),
      profile: Type.Optional(Type.Boolean({ description: "Load PowerShell profile (default: false). Only applies to shell='powershell'" })),
    }),
    async execute(_id: string, params: {
      host: string;
      command: string | string[];
      shell?: "powershell" | "cmd" | "bash" | "sh";
      timeout: number;
      yieldMs?: number;
      background?: boolean;
      workdir?: string;
      user?: string;
      profile?: boolean;
    }) {
      const { host, command, shell, timeout, workdir, user } = params;
      const yieldMs = params.yieldMs ?? 10000;
      const background = params.background ?? false;
      
      const startTime = Date.now();
      
      try {
        const { client, resolved } = await getConnection(host, user, logger);
        const { cmd } = wrapCommand(command, shell, workdir, params.profile);
        
        return new Promise((resolve) => {
          client.exec(cmd, (err, channel) => {
            if (err) {
              resolve({
                content: [{
                  type: "text",
                  text: JSON.stringify({
                    error: `Exec failed: ${err.message}`,
                    host,
                  }),
                }],
              });
              return;
            }
            
            const sessionId = generateSessionId(host);
            let stdout = "";
            let stderr = "";
            let status: "running" | "done" | "failed" = "running";
            let exitCode: number | undefined;
            let resolved2 = false;
            
            // Create session object
            const session: SSHSession = {
              host,
              channel,
              stdout: "",
              stderr: "",
              startTime,
              status: "running",
              client,
            };
            
            channel.on("data", (data: Buffer) => {
              const chunk = data.toString();
              stdout += chunk;
              session.stdout += chunk;
            });
            
            channel.stderr.on("data", (data: Buffer) => {
              const chunk = data.toString();
              stderr += chunk;
              session.stderr += chunk;
            });
            
            channel.on("close", (code: number) => {
              exitCode = code;
              status = code === 0 ? "done" : "failed";
              session.exitCode = code;
              session.status = status;
              
              if (session.timeoutTimer) clearTimeout(session.timeoutTimer);
              
              // Schedule eviction for backgrounded sessions
              if (sshSessions.has(sessionId)) {
                scheduleSessionEviction(sessionId, session);
              }
              
              if (!resolved2) {
                resolved2 = true;
                const durationMs = Date.now() - startTime;
                resolve({
                  content: [{
                    type: "text",
                    text: JSON.stringify({
                      stdout,
                      stderr: filterClixml(stderr),
                      exitCode,
                      host,
                      durationMs,
                    }),
                  }],
                });
              }
            });
            
            // Set up hard kill timeout
            session.timeoutTimer = setTimeout(() => {
              status = "failed";
              session.status = "failed";
              try {
                channel.close();
              } catch {
                // Ignore
              }
              
              if (!resolved2) {
                resolved2 = true;
                resolve({
                  content: [{
                    type: "text",
                    text: JSON.stringify({
                      error: `Command timed out after ${timeout}s`,
                      host,
                      stdout,
                      stderr: filterClixml(stderr),
                    }),
                  }],
                });
              }
            }, timeout * 1000);
            
            // Background mode: return immediately
            if (background) {
              sshSessions.set(sessionId, session);
              resolved2 = true;
              resolve({
                content: [{
                  type: "text",
                  text: JSON.stringify({
                    sessionId,
                    host,
                    status: "running",
                  }),
                }],
              });
              return;
            }
            
            // yieldMs mode: wait up to yieldMs, then background
            setTimeout(() => {
              if (!resolved2 && status === "running") {
                sshSessions.set(sessionId, session);
                resolved2 = true;
                resolve({
                  content: [{
                    type: "text",
                    text: JSON.stringify({
                      sessionId,
                      host,
                      status: "running",
                      message: `Still running after ${yieldMs}ms. Use ssh_status to check progress.`,
                    }),
                  }],
                });
              }
            }, yieldMs);
          });
        });
      } catch (err: any) {
        // Connection error
        let errorMsg = err.message || String(err);
        if (err.code === "ECONNREFUSED") {
          errorMsg = `Connection refused to ${host}`;
        } else if (err.level === "client-authentication") {
          errorMsg = `Authentication failed for ${host}`;
        }
        
        return {
          content: [{
            type: "text",
            text: JSON.stringify({
              error: errorMsg,
              host,
            }),
          }],
        };
      }
    },
  }));

  // -------------------------------------------------------------------------
  // ssh_status - Check status of a backgrounded SSH command
  // -------------------------------------------------------------------------
  api.registerTool({
    name: "ssh_status",
    description: "Check status of a backgrounded SSH command",
    parameters: Type.Object({
      sessionId: Type.String({ description: "Session ID from backgrounded ssh call" }),
    }),
    async execute(_id: string, params: { sessionId: string }) {
      const session = sshSessions.get(params.sessionId);
      
      if (!session) {
        return {
          content: [{
            type: "text",
            text: JSON.stringify({
              status: "not_found",
              sessionId: params.sessionId,
            }),
          }],
        };
      }
      
      const durationMs = Date.now() - session.startTime;
      
      return {
        content: [{
          type: "text",
          text: JSON.stringify({
            status: session.status,
            exitCode: session.exitCode,
            stdout: session.stdout,
            stderr: filterClixml(session.stderr),
            durationMs,
          }),
        }],
      };
    },
  });

  // -------------------------------------------------------------------------
  // ssh_kill - Kill a backgrounded SSH session
  // -------------------------------------------------------------------------
  api.registerTool({
    name: "ssh_kill",
    description: "Kill a backgrounded SSH session",
    parameters: Type.Object({
      sessionId: Type.String({ description: "Session ID to kill" }),
    }),
    async execute(_id: string, params: { sessionId: string }) {
      const session = sshSessions.get(params.sessionId);
      
      if (!session) {
        return {
          content: [{
            type: "text",
            text: JSON.stringify({
              status: "not_found",
              sessionId: params.sessionId,
            }),
          }],
        };
      }
      
      if (session.timeoutTimer) clearTimeout(session.timeoutTimer);
      if (session.ttlTimer) clearTimeout(session.ttlTimer);
      
      try {
        session.channel.close();
      } catch {
        // Ignore
      }
      
      session.status = "failed";
      sshSessions.delete(params.sessionId);
      
      return {
        content: [{
          type: "text",
          text: JSON.stringify({
            status: "killed",
            sessionId: params.sessionId,
          }),
        }],
      };
    },
  });

  // -------------------------------------------------------------------------
  // ssh_sessions - List active SSH sessions
  // -------------------------------------------------------------------------
  api.registerTool({
    name: "ssh_sessions",
    description: "List active backgrounded SSH sessions",
    parameters: Type.Object({}),
    async execute() {
      const sessions = [];
      
      for (const [id, session] of sshSessions) {
        sessions.push({
          sessionId: id,
          host: session.host,
          status: session.status,
          durationMs: Date.now() - session.startTime,
        });
      }
      
      return {
        content: [{
          type: "text",
          text: JSON.stringify({ sessions }),
        }],
      };
    },
  });

  // -------------------------------------------------------------------------
  // Service lifecycle
  // -------------------------------------------------------------------------
  api.registerService({
    id: "openclaw-ssh",
    start: async () => {
      logger.debug("[openclaw-ssh] service starting");
      // Pre-load SSH config
      loadSSHConfig();
    },
    stop: async () => {
      logger.debug("[openclaw-ssh] service stopping");
      killAllSessions();
      closeAllConnections();
      logger.debug("[openclaw-ssh] service stopped");
    },
  });

  logger.debug("openclaw-ssh plugin registered (v2-identitiesonly)");
}
