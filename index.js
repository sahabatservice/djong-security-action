/**
 * Djong Security & Zero-Dep Audit — Zero-dependency GitHub Action scanner.
 * Scans repositories for hardcoded secrets, cloud metadata SSRF literals,
 * dangerous execution sinks, and external dependency counts across JS/PY/PHP/.NET/Go/Rust.
 */
import fs from 'node:fs';
import path from 'node:path';

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'dist-site',
  'build',
  'target',
  'vendor',
  'bin',
  'obj',
  '__pycache__',
  '.venv',
  'venv',
]);

const CODE_EXTS = new Set([
  '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx',
  '.py', '.php', '.cs', '.go', '.rs', '.djong',
  '.yml', '.yaml', '.json', '.env', '.toml', '.xml', '.sh', '.ps1',
]);

const SECRET_RULES = [
  { id: 'github-token', label: 'GitHub Personal Access Token', regex: /\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b/ },
  { id: 'npm-token', label: 'npm Access Token', regex: /\bnpm_[A-Za-z0-9]{30,}\b/ },
  { id: 'aws-key', label: 'AWS Access Key ID', regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { id: 'openai-key', label: 'OpenAI / Provider API Key', regex: /\bsk-[A-Za-z0-9]{24,}\b/ },
  { id: 'private-key', label: 'PEM Private Key Block', regex: /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
];

const WARNING_RULES = [
  { id: 'ssrf-metadata', label: 'Cloud Metadata IP Literal', regex: /\b169\.254\.169\.254\b/ },
  { id: 'eval-sink', label: 'Dynamic eval() Call', regex: /\beval\s*\(/ },
  { id: 'shell-exec', label: 'Raw Shell Execution Sink', regex: /\b(shell_exec|os\.system)\s*\(/ },
];

/**
 * Recursively collects scannable text files under `rootDir`.
 *
 * @param {string} rootDir
 * @returns {string[]}
 */
export function walkFiles(rootDir) {
  const out = [];
  function visit(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (SKIP_DIRS.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        visit(full);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (CODE_EXTS.has(ext) || entry.name.startsWith('.env')) {
          out.push(full);
        }
      }
    }
  }
  visit(rootDir);
  return out;
}

/**
 * Counts external dependencies across common manifest files (JS, Python, PHP, .NET, Go, Rust).
 *
 * @param {string} rootDir
 * @returns {{ total: number, manifests: Array<{ file: string, count: number }> }}
 */
export function countDependencies(rootDir) {
  const manifests = [];
  let total = 0;

  const pkgPath = path.join(rootDir, 'package.json');
  if (fs.existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
      const c = Object.keys(pkg.dependencies || {}).length + Object.keys(pkg.devDependencies || {}).length;
      manifests.push({ file: 'package.json', count: c });
      total += c;
    } catch {}
  }

  const composerPath = path.join(rootDir, 'composer.json');
  if (fs.existsSync(composerPath)) {
    try {
      const cmp = JSON.parse(fs.readFileSync(composerPath, 'utf8'));
      const req = Object.keys(cmp.require || {}).filter((k) => k !== 'php' && !k.startsWith('ext-')).length;
      const dev = Object.keys(cmp['require-dev'] || {}).length;
      manifests.push({ file: 'composer.json', count: req + dev });
      total += req + dev;
    } catch {}
  }

  const goModPath = path.join(rootDir, 'go.mod');
  if (fs.existsSync(goModPath)) {
    const lines = fs.readFileSync(goModPath, 'utf8').split(/\r?\n/);
    const c = lines.filter((l) => /^\s*[a-z0-9.-]+\/[a-z0-9._-]+\s+v\d+/i.test(l) && !l.trim().startsWith('//')).length;
    manifests.push({ file: 'go.mod', count: c });
    total += c;
  }

  const cargoPath = path.join(rootDir, 'Cargo.toml');
  if (fs.existsSync(cargoPath)) {
    const text = fs.readFileSync(cargoPath, 'utf8');
    const sec = text.split(/\[dependencies\]/i)[1]?.split(/\[/)[0] || '';
    const c = sec.split(/\r?\n/).filter((l) => /^[A-Za-z0-9_-]+\s*=/.test(l.trim())).length;
    manifests.push({ file: 'Cargo.toml', count: c });
    total += c;
  }

  return { total, manifests };
}

/**
 * Scans `rootDir` and returns structured security and dependency audit results.
 *
 * @param {string} rootDir
 */
export function scanDirectory(rootDir) {
  if (typeof rootDir !== 'string' || !rootDir.trim() || rootDir.includes('\0')) {
    throw new Error('Invalid scan directory path.');
  }
  const absRoot = path.resolve(rootDir);
  const files = walkFiles(absRoot);
  const secrets = [];
  const warnings = [];

  for (const filePath of files) {
    const rel = path.relative(absRoot, filePath).replace(/\\/g, '/');
    let text = '';
    try {
      const stat = fs.statSync(filePath);
      if (stat.size > 1_048_576) continue;
      text = fs.readFileSync(filePath, 'utf8');
    } catch {
      continue;
    }

    const lines = text.split(/\r?\n/);
    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx];
      if (line.includes('djong-audit-ignore')) continue;
      for (const rule of SECRET_RULES) {
        if (rule.regex.test(line)) {
          secrets.push({ file: rel, line: idx + 1, rule: rule.id, label: rule.label });
        }
      }
      for (const rule of WARNING_RULES) {
        if (rule.regex.test(line)) {
          warnings.push({ file: rel, line: idx + 1, rule: rule.id, label: rule.label });
        }
      }
    }
  }

  const deps = countDependencies(absRoot);
  return { scannedFiles: files.length, secrets, warnings, deps };
}

/**
 * Writes audit metrics to GitHub Actions step outputs (`GITHUB_OUTPUT`) and job summary (`GITHUB_STEP_SUMMARY`) when present.
 *
 * @param {{ scannedFiles: number, secrets: Array<object>, warnings: Array<object>, deps: { total: number } }} result - Repository scan result.
 */
function writeGitHubOutputs(result) {
  const outPath = process.env.GITHUB_OUTPUT;
  if (outPath) {
    fs.appendFileSync(
      outPath,
      `secrets-found=${result.secrets.length}\nwarnings-found=${result.warnings.length}\ndependency-count=${result.deps.total}\n`
    );
  }
  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (summaryPath) {
    const lines = [
      '## Djong Security & Zero-Dep Audit',
      '',
      '| Metric | Value |',
      '| --- | --- |',
      `| Files Scanned | ${result.scannedFiles} |`,
      `| Potential Secrets | ${result.secrets.length} |`,
      `| Security Warnings | ${result.warnings.length} |`,
      `| External Dependencies | ${result.deps.total} |`,
      '',
    ];
    fs.appendFileSync(summaryPath, lines.join('\n'));
  }
}

// Execute automatically when invoked directly by GitHub Actions or Node CLI
const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
if (isMain) {
  const target = process.env.INPUT_PATH || process.argv[2] || '.';
  const failOnSecrets = (process.env['INPUT_FAIL-ON-SECRETS'] || 'true').toLowerCase() !== 'false';
  const maxDeps = Number(process.env['INPUT_MAX-DEPENDENCIES'] ?? -1);

  const result = scanDirectory(target);
  writeGitHubOutputs(result);

  console.log(`[djong-security-action] Scanned ${result.scannedFiles} files`);
  console.log(`[djong-security-action] Secrets: ${result.secrets.length}, Warnings: ${result.warnings.length}, Dependencies: ${result.deps.total}`);

  const escapeAnnotation = (val) => String(val).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
  for (const s of result.secrets) {
    console.log(`::error file=${escapeAnnotation(s.file)},line=${s.line}::${escapeAnnotation(s.label)} (${escapeAnnotation(s.rule)})`);
  }
  for (const w of result.warnings) {
    console.log(`::warning file=${escapeAnnotation(w.file)},line=${w.line}::${escapeAnnotation(w.label)} (${escapeAnnotation(w.rule)})`);
  }

  if (failOnSecrets && result.secrets.length > 0) {
    process.exitCode = 1;
  }
  if (maxDeps >= 0 && result.deps.total > maxDeps) {
    console.log(`::error::External dependency count (${result.deps.total}) exceeds limit (${maxDeps})`);
    process.exitCode = 1;
  }
}
