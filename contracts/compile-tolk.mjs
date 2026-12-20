#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runTolkCompiler, getTolkCompilerVersion } from './node_modules/@ton/tolk-js/dist/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const entryPath = path.join(__dirname, 'registry.tolk');
const outBocPath = path.join(__dirname, 'build', 'registry_tolk.code.boc');

const version = await getTolkCompilerVersion();
const res = await runTolkCompiler({
  entrypointFileName: 'registry.tolk',
  fsReadCallback: (p) => fs.readFileSync(path.join(__dirname, p), 'utf8'),
  optimizationLevel: 2,
  withStackComments: false,
});

if (res.status !== 'ok') {
  console.error('Tolk compilation failed:\n', res.message);
  process.exit(1);
}

const bocBytes = Buffer.from(res.codeBoc64, 'base64');
fs.mkdirSync(path.dirname(outBocPath), { recursive: true });
fs.writeFileSync(outBocPath, bocBytes);

console.log(`Tolk ${version} compiled registry.tolk -> ${path.relative(process.cwd(), outBocPath)}`);
console.log(`  codeHash: ${res.codeHashHex}`);
console.log(`  BoC size: ${bocBytes.length} bytes`);
