import { spawnSync } from 'node:child_process';
import {
  cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, test } from 'vitest';

const repository = fileURLToPath(new URL('../', import.meta.url));
const successMessage = 'Installed package exports verified';

// With TMPDIR inside the checkout, the consumer temp directory is created
// beside the checkout. A working same-named package planted in that
// parent's node_modules must never satisfy verification of the tarball.
function verifyWithParentShadow({ mutateManifest, expectedError } = {}) {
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
    if (tsc.error) throw tsc.error;
    expect(tsc.status, tsc.stdout + tsc.stderr).toBe(0);
    const planted = join(parent, 'node_modules', '@stephenspage', 'webhook-verify');
    mkdirSync(planted, { recursive: true });
    cpSync(join(copy, 'package.json'), join(planted, 'package.json'));
    cpSync(join(copy, 'dist'), join(planted, 'dist'), { recursive: true });

    if (mutateManifest) {
      const manifestPath = join(copy, 'package.json');
      const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
      mutateManifest(manifest);
      writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
    }

    const insideTemp = join(copy, '.tmp-inside');
    mkdirSync(insideTemp);
    const { status, signal, error, stdout, stderr } = spawnSync('npm', ['run', 'verify:tarball'], {
      cwd: copy,
      encoding: 'utf8',
      env: { ...process.env, TMPDIR: insideTemp },
    });
    if (error) throw error;
    const output = `${stdout}\n${stderr}`;
    expect(signal, output).toBeNull();
    if (expectedError) {
      expect(status, output).toBeGreaterThan(0);
      expect(output).toContain(expectedError);
      expect(output).not.toContain(successMessage);
    } else {
      expect(status, output).toBe(0);
      expect(output).toContain(successMessage);
    }
  } finally {
    rmSync(parent, { recursive: true, force: true });
  }
}

test('verify:tarball verifies an intact package with a working parent copy', () => {
  verifyWithParentShadow();
}, 180_000);

test('verify:tarball rejects a renamed package despite a working parent copy', () => {
  verifyWithParentShadow({
    mutateManifest(manifest) {
      manifest.name = '@stephenspage/renamed-fixture';
    },
    expectedError: 'Expected @stephenspage/webhook-verify to be installed in the consumer',
  });
}, 180_000);

test('verify:tarball rejects a missing root declaration despite a working parent copy', () => {
  verifyWithParentShadow({
    mutateManifest(manifest) {
      manifest.scripts.build = 'tsc && node -e "require(\'fs\').rmSync(\'dist/index.d.ts\')"';
    },
    expectedError: 'Expected ./dist/index.d.ts from the installed tarball in the consumer',
  });
}, 180_000);
