// The first module the MCP server process evaluates (src/mcp/main.ts imports it before anything
// else): stdout belongs to the protocol, so the global console is replaced by one whose every method
// (log, info, debug, dir, table, count, group, trace, timeLog, assert, ...) writes to stderr. Code
// evaluated after this, the SDK's included, finds only that console.
import { Console } from 'node:console';

globalThis.console = new Console({ stdout: process.stderr, stderr: process.stderr });
