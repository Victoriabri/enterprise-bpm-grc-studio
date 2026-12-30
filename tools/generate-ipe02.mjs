#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Generates real IPE-02 (CI/CD & PR Merge Population Log) directly from git history (COSO P13)
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const outPath = path.join(REPO_ROOT, 'artifacts', 'ipe-02-git-merge-log.json');

const raw = execFileSync(
  'git',
  ['log', '--merges', '--first-parent', '--pretty=format:%H|%aI|%an|%s', '-n', '50'],
  { cwd: REPO_ROOT, encoding: 'utf8' },
).trim();

const merges = raw
  ? raw.split('\n').map((line) => {
      const [sha, authored_at, author, subject] = line.split('|');
      return { commit_sha: sha, authored_at, author, subject };
    })
  : [];

const headSha = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: REPO_ROOT, encoding: 'utf8' }).trim();
const payload = {
  ipe_id: 'IPE-02',
  source_system: 'git_first_parent_merge_history',
  generated_at: new Date().toISOString(),
  head_sha: headSha,
  merges_count: merges.length,
  merges,
};
payload.sha256 = crypto.createHash('sha256').update(JSON.stringify(merges)).digest('hex');

fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, `${JSON.stringify(payload, null, 2)}\n`, 'utf8');
console.log(JSON.stringify({ status: 'PASS', ipe_id: 'IPE-02', merges_count: merges.length, out: path.relative(REPO_ROOT, outPath) }));
