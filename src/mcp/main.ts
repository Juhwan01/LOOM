// The LOOM MCP server process: plugins/loom/.mcp.json runs its bundle (plugins/loom/scripts/
// loom-mcp.mjs) over stdio. stdout belongs to the protocol and carries nothing else: ./console.ts is
// imported first, so the global console writes to stderr before any other module runs. Diagnostics
// on stderr are fixed text (never a secret, a header value or provider body text). The real effects
// are wired here only: the OS secure store and the GitHub CLI; the provider APIs (api.github.com,
// the pack's https://<site>.atlassian.net, slack.com/api) are the tools' defaults.
import './console.ts';
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import { createGhCli } from '../connection/gh.ts';
import { nodeRunner, storeFor } from '../secret/store.ts';
import { createLoomMcpServer, mcpDataDir, type McpDeps } from './server.ts';

const dataDir = mcpDataDir(process.env);
if (dataDir === null) process.stderr.write('loom-mcp: no usable data directory (LOOM_DATA_DIR); every tool answers with an error\n');
const deps: McpDeps = { store: storeFor(process.platform, nodeRunner), gh: createGhCli(nodeRunner), now: () => new Date() };
serveStdio(() => createLoomMcpServer(deps, dataDir), { onerror: (error) => void process.stderr.write(`loom-mcp: the MCP connection reported an error (${error.name})\n`) });
