#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';

const archive = process.argv[2] && path.resolve(process.argv[2]);
if (!archive) throw new Error('usage: node scripts/test-bundlers.mjs <package.tgz>');
if (!process.version.startsWith('v18.')) throw new Error('test-bundlers.mjs needs Node 18, got ' + process.version);

const name = 'headersafe';
const esmEntry = "import { generateNonce } from 'headersafe';\nconst nonce = generateNonce();\nif (typeof nonce !== 'string' || nonce.length < 16) throw new Error('missing nonce');\nconsole.log('ENTRY_OK');\n";
const cjsEntry = "const { generateNonce } = require('headersafe');\nconst nonce = generateNonce();\nif (typeof nonce !== 'string' || nonce.length < 16) throw new Error('missing nonce');\nconsole.log('ENTRY_OK');\n";
const noCrypto = "delete globalThis.process;\ndelete globalThis.crypto;\nconst { generateNonce } = require('headersafe');\ntry {\n  generateNonce();\n  throw new Error('missing clear randomness error');\n} catch (error) {\n  if (!error || error.code !== 'ERR_HEADSAFE_RNG') throw error;\n  console.log('NO_CRYPTO_OK');\n}\n";
const scratch = mkdtempSync(path.join(tmpdir(), name.replace(/[^a-z0-9]+/gi, '') + '-bundlers-'));
const app = path.join(scratch, 'app');

function write(file, text) {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, text);
}
function run(command, args, options = {}) {
  const result = spawnSync(command, args, { cwd: options.cwd || scratch, encoding: 'utf8', timeout: options.timeout || 120000, maxBuffer: 8 * 1024 * 1024 });
  const out = (result.stdout || '') + (result.stderr || '');
  if (result.error || result.status !== 0) throw new Error((options.label || command) + ' failed\n' + out);
  if (options.expect && !out.includes(options.expect)) throw new Error((options.label || command) + ' missed ' + options.expect + '\n' + out);
  return result;
}
function install(cwd, packages) {
  run('npm', ['install', '--ignore-scripts', '--no-audit', '--no-fund', '--silent', ...packages], { cwd, timeout: 240000, label: 'npm install' });
}
function execute(file, expect = 'ENTRY_OK') {
  run(process.execPath, [file], { cwd: app, timeout: 30000, label: path.basename(file), expect });
}

async function webpackBuild(entry, outdir, outfile, moduleOutput, webpack) {
  const output = { path: path.join(app, outdir), filename: outfile };
  if (moduleOutput) Object.assign(output, { module: true, library: { type: 'module' }, chunkFormat: 'module' });
  const compiler = webpack({ mode: 'production', target: 'node', context: app, entry: './' + entry, output, experiments: moduleOutput ? { outputModule: true } : {}, externalsPresets: { node: true } });
  const stats = await new Promise((resolve, reject) => compiler.run((error, value) => error ? reject(error) : resolve(value)));
  await new Promise((resolve) => compiler.close(resolve));
  const info = stats.toJson({ errors: true, warnings: true });
  if (info.errors.length) throw new Error('webpack errors: ' + info.errors.map((x) => x.message || x).join('\n'));
  const warnings = (info.warnings || []).map((x) => x.message || String(x));
  if (warnings.length) throw new Error('webpack warnings: ' + warnings.join('\n'));
  execute(path.join(app, outdir, outfile));
}

async function rollupBuild(entry, outdir, outfile, format, rollup, nodeResolve, commonjs) {
  const warnings = [];
  const bundle = await rollup({ input: path.join(app, entry), plugins: [nodeResolve({ preferBuiltins: true }), commonjs()], onwarn: (warning) => warnings.push(warning.message || String(warning)) });
  if (warnings.length) throw new Error('rollup warnings: ' + warnings.join('\n'));
  await bundle.write({ dir: path.join(app, outdir), format, entryFileNames: outfile, chunkFileNames: 'chunk-[hash]' + (format === 'es' ? '.mjs' : '.cjs') });
  await bundle.close();
  execute(path.join(app, outdir, outfile));
}

try {
  write(path.join(scratch, 'package.json'), '{"private":true}\n');
  install(scratch, ['webpack@5.99.9', 'rollup@4.40.2', '@rollup/plugin-commonjs@28.0.3', '@rollup/plugin-node-resolve@16.0.1']);
  const require = createRequire(path.join(scratch, 'package.json'));
  const webpack = require('webpack');
  const rollupModule = require('rollup');
  const rollup = rollupModule.rollup || (rollupModule.default && rollupModule.default.rollup);
  const commonjsModule = require('@rollup/plugin-commonjs');
  const resolveModule = require('@rollup/plugin-node-resolve');
  const commonjs = commonjsModule.default || commonjsModule;
  const nodeResolve = resolveModule.nodeResolve || resolveModule.default;
  mkdirSync(app, { recursive: true });
  write(path.join(app, 'package.json'), '{"private":true,"type":"module"}\n');
  install(app, [archive, 'jest@27.5.1']);
  write(path.join(app, 'entry-esm.mjs'), esmEntry);
  write(path.join(app, 'entry-cjs.cjs'), cjsEntry);
  write(path.join(app, 'no-crypto.cjs'), noCrypto);
  await webpackBuild('entry-esm.mjs', 'wp-esm', 'bundle.mjs', true, webpack);
  await webpackBuild('entry-cjs.cjs', 'wp-cjs', 'bundle.cjs', false, webpack);
  await rollupBuild('entry-esm.mjs', 'rollup-esm', 'bundle.mjs', 'es', rollup, nodeResolve, commonjs);
  await rollupBuild('entry-cjs.cjs', 'rollup-cjs', 'bundle.cjs', 'cjs', rollup, nodeResolve, commonjs);
  execute(path.join(app, 'no-crypto.cjs'), 'NO_CRYPTO_OK');
  write(path.join(app, 'package.test.js'), "const { generateNonce } = require('headersafe');\ntest('nonce', () => { expect(typeof generateNonce()).toBe('string'); });\n");
  write(path.join(app, 'jest.config.cjs'), 'module.exports = { testEnvironment: "node" };\n');
  run(process.execPath, [path.join(app, 'node_modules', 'jest', 'bin', 'jest.js'), '--runInBand'], { cwd: app, timeout: 120000, label: 'jest 27', expect: '1 passed' });
  console.log('BUNDLER_NODE18_OK warnings-none jest27');
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
