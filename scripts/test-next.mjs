#!/usr/bin/env node
import { spawn, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const archive = process.argv[2] ? path.resolve(process.argv[2]) : null;
if (!archive) {
  console.error('usage: node scripts/test-next.mjs <package.tgz>');
  process.exit(2);
}

const scratch = mkdtempSync(path.join(tmpdir(), 'headersafe-next-'));
const app = path.join(scratch, 'app');
const env = { ...process.env, NEXT_TELEMETRY_DISABLED: '1', CI: '1' };


function run(command, args, timeout, label) {
  const result = spawnSync(command, args, {
    cwd: app,
    env,
    encoding: 'utf8',
    timeout,
    maxBuffer: 8 * 1024 * 1024
  });
  if (result.error || result.status !== 0) {
    console.error(label + ' failed');
    console.error(result.stdout || '');
    console.error(result.stderr || '');
    if (result.error) console.error(result.error.message);
    process.exit(1);
  }
  return result;
}

function write(file, content) {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, content);
}

async function stop(server) {
  if (server.exitCode !== null) return;
  server.kill('SIGTERM');
  let deadline = Date.now() + 2500;
  while (server.exitCode === null && Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  if (server.exitCode === null) {
    server.kill('SIGKILL');
    deadline = Date.now() + 2500;
    while (server.exitCode === null && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
}

async function requestWhenReady(server, port, route) {
  let lastError = null;
  for (let attempt = 0; attempt < 100; attempt += 1) {
    if (server.exitCode !== null) throw new Error('next start exited before answering');
    try {
      return await fetch('http://127.0.0.1:' + port + route, { redirect: 'manual' });
    } catch (error) {
      lastError = error;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
  throw lastError || new Error('next start did not answer');
}

async function checkBuiltServer(label) {
  const port = 37100 + Math.floor(Math.random() * 800);
  const nextBin = path.join(app, 'node_modules', '.bin', 'next');
  const server = spawn(nextBin, ['start', '-p', String(port)], {
    cwd: app,
    env,
    stdio: ['ignore', 'pipe', 'pipe']
  });
  try {
    const response = await requestWhenReady(server, port, '/');
    const csp = response.headers.get('content-security-policy');
    if (response.status !== 200) throw new Error('middleware route returned ' + response.status);
    if (!csp || !csp.includes('default-src')) throw new Error('middleware response missed the headersafe content security policy');
    if (response.headers.get('referrer-policy') !== 'no-referrer') throw new Error('middleware response missed the headersafe referrer policy');
    console.log('NEXT_OK ' + label + ' status=' + response.status);
  } finally {
    await stop(server);
  }
}

try {
  write(path.join(app, 'package.json'), '{"private":true,"type":"module"}\n');
  write(path.join(app, 'next.config.mjs'), 'export default {};\n');
  write(path.join(app, 'app', 'layout.jsx'), 'export default function RootLayout({ children }) { return <html><body>{children}</body></html>; }\n');
  write(path.join(app, 'app', 'page.jsx'), 'export default function Page() { return <main>ok</main>; }\n');
  write(path.join(app, 'middleware.js'), "import { NextResponse } from 'next/server';\nimport { applySecurityHeaders } from 'headersafe';\n\nexport function middleware(request) {\n  const response = NextResponse.next();\n  applySecurityHeaders(response.headers);\n  return response;\n}\n");

  const install = spawnSync('npm', ['install', '--ignore-scripts', '--no-audit', '--no-fund', '--silent', 'next@15.5.31', 'react@19.3.1', 'react-dom@19.3.1', archive], {
    cwd: app,
    env,
    encoding: 'utf8',
    timeout: 240000,
    maxBuffer: 4 * 1024 * 1024
  });
  if (install.error || install.status !== 0) {
    console.error('next integration dependency install failed');
    console.error(install.stdout || '');
    console.error(install.stderr || '');
    process.exit(1);
  }

  const nextBin = path.join(app, 'node_modules', '.bin', 'next');
  const started = Date.now();
  run(nextBin, ['build'], 240000, 'webpack next build');
  await checkBuiltServer('webpack');
  rmSync(path.join(app, '.next'), { recursive: true, force: true });
  run(nextBin, ['build', '--turbopack'], 240000, 'turbopack next build');
  await checkBuiltServer('turbopack');
  console.log('NEXT_INTEGRATION_OK seconds=' + Math.round((Date.now() - started) / 1000));
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
