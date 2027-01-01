#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const archive = process.argv[2] ? path.resolve(process.argv[2]) : null;
if (!archive) {
  console.error('usage: node scripts/test-bundlers.mjs <package.tgz>');
  process.exit(2);
}
if (!process.version.startsWith('v18.')) {
  console.error('test-bundlers.mjs must run with a real Node 18 binary, got ' + process.version);
  process.exit(2);
}

const releasedSpec = 'headersafe@1.1.1';
const packageName = 'headersafe';
const scratch = mkdtempSync(path.join(tmpdir(), 'headersafe-bundlers--'));
const toolVersions = [
  'webpack@5.99.9',
  'rollup@4.40.2',
  '@rollup/plugin-commonjs@28.0.3',
  '@rollup/plugin-node-resolve@16.0.1'
];

function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    encoding: 'utf8',
    timeout: options.timeout || 120000,
    cwd: options.cwd,
    env: options.env || process.env,
    maxBuffer: 8 * 1024 * 1024
  });
  if (result.error || result.status !== 0) {
    const detail = (options.label || command) + ' failed\nexit ' + (result.error ? result.error.message : result.status) + '\nstdout:\n' + (result.stdout || '') + '\nstderr:\n' + (result.stderr || '');
    throw new Error(detail);
  }
  return result;
}

function write(file, content) {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, content);
}

function install(cwd, packages) {
  run('npm', ['install', '--ignore-scripts', '--no-audit', '--no-fund', '--silent', ...packages], {
    cwd,
    timeout: 240000,
    label: 'npm install in ' + path.basename(cwd)
  });
}

function writeHelpers() {
  write(path.join(scratch, 'run-webpack.mjs'), `import { createRequire } from 'node:module';
import path from 'node:path';

const require = createRequire(import.meta.url);
const webpack = require('webpack');
const [project, entry, outdir, outfile, outputKind] = process.argv.slice(2);
const outputModule = outputKind === 'module';
const output = {
  path: path.join(project, outdir),
  filename: outfile
};
if (outputModule) {
  output.module = true;
  output.library = { type: 'module' };
  output.chunkFormat = 'module';
}
const compiler = webpack({
  mode: 'production',
  target: 'node',
  context: project,
  entry: './' + entry,
  output,
  experiments: outputModule ? { outputModule: true } : {},
  externalsPresets: { node: true }
});
compiler.run((error, stats) => {
  compiler.close(() => {});
  if (error) {
    console.error(error.stack || error.message || String(error));
    process.exit(1);
  }
  if (!stats) {
    console.error('webpack returned no stats');
    process.exit(1);
  }
  const info = stats.toJson({ errors: true, warnings: true });
  const messages = (items) => (items || []).map((item) => String(item.message || item));
  const errors = messages(info.errors);
  const warnings = messages(info.warnings);
  if (errors.length) {
    console.error(errors.join('\\n'));
    process.exit(1);
  }
  console.log(JSON.stringify({ warnings }));
});
`);
  write(path.join(scratch, 'run-rollup.mjs'), `import { createRequire } from 'node:module';
import path from 'node:path';

const require = createRequire(import.meta.url);
const rollupPackage = require('rollup');
const rollup = rollupPackage.rollup || (rollupPackage.default && rollupPackage.default.rollup);
const commonjsModule = require('@rollup/plugin-commonjs');
const commonjs = commonjsModule.default || commonjsModule;
const resolveModule = require('@rollup/plugin-node-resolve');
const nodeResolve = resolveModule.nodeResolve || resolveModule.default;
const [project, entry, outdir, format] = process.argv.slice(2);
const warnings = [];
const bundle = await rollup({
  input: path.join(project, entry),
  plugins: [nodeResolve({ preferBuiltins: true }), commonjs()],
  onwarn(warning) {
    warnings.push(String(warning.message || warning));
  }
});
const extension = format === 'es' ? 'mjs' : 'cjs';
await bundle.write({
  dir: path.join(project, outdir),
  format,
  entryFileNames: 'bundle.' + extension,
  chunkFileNames: 'chunk-[hash].' + extension
});
await bundle.close();
console.log(JSON.stringify({ warnings }));
`);
}

const esmEntry = "import { generateNonce } from 'headersafe';\nconst nonce = generateNonce();\nif (typeof nonce !== 'string' || nonce.length < 16) throw new Error('missing nonce');\nconsole.log('ENTRY_OK');\n";
const cjsEntry = "const { generateNonce } = require('headersafe');\nconst nonce = generateNonce();\nif (typeof nonce !== 'string' || nonce.length < 16) throw new Error('missing nonce');\nconsole.log('ENTRY_OK');\n";

function writeProject(kind, packageSpec) {
  const project = path.join(scratch, kind);
  mkdirSync(project, { recursive: true });
  write(path.join(project, 'package.json'), '{"private":true,"type":"module"}\n');
  install(project, [packageSpec]);
  write(path.join(project, 'entry-esm.mjs'), esmEntry);
  write(path.join(project, 'entry-cjs.cjs'), cjsEntry);
  writeNoCryptoCheck(project);
  return project;
}

function parseJsonOutput(result, label) {
  const line = (result.stdout || '').trim().split('\n').filter(Boolean).pop();
  try {
    return JSON.parse(line);
  } catch (error) {
    throw new Error(label + ' did not produce JSON output: ' + (result.stdout || result.stderr));
  }
}

function normalizeWarnings(warnings, project) {
  return warnings.map((warning) => warning.split(project).join('<project>').replace(/\s+/g, ' ').trim());
}

function execute(file, cwd, label, expected = 'ENTRY_OK') {
  const result = spawnSync(process.execPath, [file], {
    cwd,
    encoding: 'utf8',
    timeout: 30000,
    maxBuffer: 1024 * 1024
  });
  if (result.error || result.status !== 0 || !(result.stdout || '').includes(expected)) {
    throw new Error(label + ' did not start on Node 18\nexit ' + (result.error ? result.error.message : result.status) + '\nstdout:\n' + (result.stdout || '') + '\nstderr:\n' + (result.stderr || ''));
  }
}

async function buildProject(project) {
  const node = process.execPath;
  const outputs = { webpackWarnings: {}, rollupWarnings: {} };
  execute(path.join(project, 'no-crypto-check.cjs'), project, 'clear error without a secure random source', 'NO_CRYPTO_OK');
  const webpackJobs = [
    ['esm', 'entry-esm.mjs', 'dist-webpack-esm', 'bundle.mjs', 'module'],
    ['cjs', 'entry-cjs.cjs', 'dist-webpack-cjs', 'bundle.cjs', 'commonjs']
  ];
  for (const [kind, entry, outdir, outfile, outputKind] of webpackJobs) {
    const result = run(node, [path.join(scratch, 'run-webpack.mjs'), project, entry, outdir, outfile, outputKind], { timeout: 120000, label: 'webpack ' + kind });
    outputs.webpackWarnings[kind] = parseJsonOutput(result, 'webpack ' + kind).warnings;
    execute(path.join(project, outdir, outfile), project, 'webpack ' + kind + ' bundle');
  }
  const rollupJobs = [
    ['esm', 'entry-esm.mjs', 'dist-rollup-esm', 'bundle.mjs', 'es'],
    ['cjs', 'entry-cjs.cjs', 'dist-rollup-cjs', 'bundle.cjs', 'cjs']
  ];
  for (const [kind, entry, outdir, outfile, format] of rollupJobs) {
    const result = run(node, [path.join(scratch, 'run-rollup.mjs'), project, entry, outdir, format], { timeout: 120000, label: 'rollup ' + kind });
    outputs.rollupWarnings[kind] = parseJsonOutput(result, 'rollup ' + kind).warnings;
    execute(path.join(project, outdir, outfile), project, 'rollup ' + kind + ' bundle');
  }
  return outputs;
}

function writeNoCryptoCheck(project) {
  write(path.join(project, 'no-crypto-check.cjs'), [
    "delete globalThis.process;",
    "delete globalThis.crypto;",
    "const { generateNonce } = require('headersafe');",
    "try {",
    "  generateNonce();",
    "  throw new Error('missing clear randomness error');",
    "} catch (error) {",
    "  if (!error || error.code !== 'ERR_HEADSAFE_RNG') throw error;",
    "  console.log('NO_CRYPTO_OK');",
    "}",
  ].join('\n') + '\n');
}

async function main() {
  write(path.join(scratch, 'package.json'), '{"private":true,"type":"module"}\n');
  install(scratch, toolVersions);
  writeHelpers();
  const candidate = writeProject('candidate', archive);
  const released = writeProject('released', releasedSpec);
  const candidateResult = await buildProject(candidate);
  const releasedResult = await buildProject(released);
  for (const kind of ['esm', 'cjs']) {
    const current = normalizeWarnings(candidateResult.webpackWarnings[kind], candidate);
    const before = normalizeWarnings(releasedResult.webpackWarnings[kind], released);
    if (JSON.stringify(current) !== JSON.stringify(before)) {
      throw new Error('webpack ' + kind + ' warnings differ from the released package\ncurrent: ' + JSON.stringify(current) + '\nreleased: ' + JSON.stringify(before));
    }
  }
  console.log('BUNDLER_NODE18_OK webpack-esm webpack-cjs rollup-esm rollup-cjs warnings-match-released');
}

try {
  await main();
} catch (error) {
  console.error(error && error.message ? error.message : error);
  process.exitCode = 1;
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
