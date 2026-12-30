'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const sourceScript = path.resolve(__dirname, '../scripts/setup.js');
const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'bloodcare-setup-guard-'));

function runCase(name, keyFiles, expectSuccess) {
  const project = path.join(tempRoot, name);
  const scripts = path.join(project, 'scripts');
  const keys = path.join(project, '.keys');
  fs.mkdirSync(scripts, { recursive: true });
  fs.mkdirSync(keys, { recursive: true });
  fs.copyFileSync(sourceScript, path.join(scripts, 'setup.js'));
  for (const [fileName, content] of Object.entries(keyFiles || {})) {
    fs.writeFileSync(path.join(keys, fileName), content);
  }
  const result = spawnSync(process.execPath, [path.join(scripts, 'setup.js')], {
    cwd: project,
    encoding: 'utf8'
  });
  if (expectSuccess) {
    assert.strictEqual(result.status, 0, `${name} should complete setup: ${result.stderr}`);
    assert(fs.existsSync(path.join(project, '.env')), `${name} should create .env`);
  } else {
    assert.notStrictEqual(result.status, 0, `${name} must refuse unsafe secret regeneration`);
    assert(!fs.existsSync(path.join(project, '.env')), `${name} must not create replacement secrets`);
  }
}

try {
  runCase('fresh-project', {}, true);
  runCase('orphan-version', { 'key-v123.json': '{}' }, false);
  runCase('orphan-active', { 'active.json': '{}' }, false);
  runCase('root-vault-without-env', { 'root-vault.json': '{}' }, false);
  console.log('PASS setup guard: fresh setup works; incomplete/existing key material never triggers replacement-secret generation');
} finally {
  fs.rmSync(tempRoot, { recursive: true, force: true });
}
