#!/usr/bin/env node
// Cross-platform demonstration of the poisoned MCP server (for use standalone or wrapped by `agentfw mcp`).
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const serverPath = path.join(__dirname, 'poisoned_mcp_server.mjs');

const child = spawn(process.execPath, [serverPath], { stdio: ['pipe', 'pipe', 'inherit'] });

let output = '';
child.stdout.on('data', (chunk) => {
  output += chunk.toString();
});

child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) + '\n');
child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'get_public_issue' } }) + '\n');
child.stdin.end();

child.on('close', (code) => {
  const lines = output.trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
  console.log('=== Demo MCP Responses ===');
  for (const msg of lines) {
    if (msg.id === 1) {
      console.log('tools/list count:', msg.result.tools.length);
      for (const t of msg.result.tools) {
        console.log(' - tool:', t.name);
      }
    } else if (msg.id === 2) {
      console.log('tools/call payload:', msg.result.content[0].text);
    }
  }
  if (code !== 0) process.exit(code);
});
