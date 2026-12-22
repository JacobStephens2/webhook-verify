import { spawnSync } from 'node:child_process';
import {
  cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, test } from 'vitest';

const repository = fileURLToPath(new URL('../', import.meta.url));

// With TMPDIR inside the checkout, the consumer temp directory is created
// beside the checkout. A working same-named package planted in that
// parent's node_modules must never satisfy verification of the tarball.
function verifyWithParentShadow(mutateManifest) {
  const parent = mkdtempSync(join(tmpdir(), 'webhook-verify-shadow-'));
  try {
    const copy = join(parent, 'repo');
    mkdirSync(copy);
    cpSync(repository, copy, {
      recursive: true,
      filter: (source) =>
        !source.includes(`${join(repository, '.git')}`) &&
        !source.includes(`${join(repository, 'node_modules')}`) &&
        !source.includes(`${join(repository, 'dist')}`) &&
        !source.includes(`${join(repository, '.validation-logs')}`) &&
        !source.includes(`${join(repository, '.agents')}`),
    });
    symlinkSync(join(repository, 'node_modules'), join(copy, 'node_modules'), 'dir');

    // Build once so the planted parent copy is a working package.
    const tsc = spawnSync(
      process.execPath,
      [join(copy, 'node_modules', 'typescript', 'bin', 'tsc')],
      { cwd: copy, encoding: 'utf8' },
    );
    expect(tsc.status, tsc.stderr).toBe(0);
    const planted = join(parent, 'node_modules', '@stephenspage', 'webhook-verify');
    mkdirSync(planted, { recursive: true });
    cpSync(join(copy, 'package.json'), join(planted, 'package.json'));
    cpSync(join(copy, 'dist'), join(planted, 'dist'), { recursive: true });

    const manifestPath = join(copy, 'package.json');
    const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
    mutateManifest(manifest);
    writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));

    const insideTemp = join(copy, '.tmp-inside');
    mkdirSync(insideTemp);
    const result = spawnSync('npm', ['run', 'verify:package'], {
      cwd: copy,
      encoding: 'utf8',
      env: { ...process.env, TMPDIR: insideTemp },
    });
    return {
      status: result.status,
      output: `${result.stdout ?? ''}\n${result.stderr ?? ''}`,
    };
  } finally {
    rmSync(parent, { recursive: true, force: true });
  }
}

test('verify:package fails instead of resolving a parent copy of a renamed package', () => {
  const { status, output } = verifyWithParentShadow((manifest) => {
    manifest.name = '@stephenspage/renamed-fixture';
  });
  expect(output).not.toContain('Installed package exports verified');
  expect(status).not.toBe(0);
}, 180_000);

test('verify:package fails instead of resolving parent types for a missing declaration', () => {
  const { status, output } = verifyWithParentShadow((manifest) => {
    manifest.scripts.build = 'tsc && node -e "require(\'fs\').rmSync(\'dist/index.d.ts\')"';
  });
  expect(output).not.toContain('Installed package exports verified');
  expect(status).not.toBe(0);
}, 180_000);
