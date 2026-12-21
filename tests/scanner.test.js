import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { scanDirectory } from '../index.js';

test('detects hardcoded secrets, SSRF metadata, and counts external dependencies', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'djong-sec-'));
  try {
    fs.writeFileSync(
      path.join(dir, 'app.js'),
      'const key = "AKIA" + "IOSFODNN7EXAMPLE";\nconst raw = "AKIAIOSFODNN7EXAMPLE";\nconst meta = "http://169.254.169.254/latest";\n'
    );
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ dependencies: { a: '1.0.0', b: '2.0.0' } }));

    const res = scanDirectory(dir);
    assert.equal(res.secrets.length, 1);
    assert.equal(res.secrets[0].rule, 'aws-key');
    assert.equal(res.warnings.length, 1);
    assert.equal(res.warnings[0].rule, 'ssrf-metadata');
    assert.equal(res.deps.total, 2);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('passes cleanly on zero-dependency repository without secrets', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'djong-clean-'));
  try {
    fs.writeFileSync(path.join(dir, 'index.js'), 'export const hello = () => "ok";\n');
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ dependencies: {} }));
    const res = scanDirectory(dir);
    assert.equal(res.secrets.length, 0);
    assert.equal(res.warnings.length, 0);
    assert.equal(res.deps.total, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
