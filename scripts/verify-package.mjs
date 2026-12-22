import { execFileSync } from 'node:child_process';
import {
  copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const repository = realpathSync(fileURLToPath(new URL('../', import.meta.url)));
const npm = process.env.npm_execpath;

// Keep the checkout's node_modules out of the consumer's resolution path.
const systemTemp = realpathSync(tmpdir());
const relativeTemp = relative(repository, systemTemp);
const tempIsInRepository = !isAbsolute(relativeTemp) && relativeTemp.split(sep)[0] !== '..';
const temporaryParent = tempIsInRepository ? dirname(repository) : systemTemp;
const temporaryDirectory = mkdtempSync(join(temporaryParent, 'webhook-verify-'));

function runNode(args, cwd) {
  execFileSync(process.execPath, args, { cwd, stdio: 'inherit' });
}

try {
  const packDirectory = join(temporaryDirectory, 'pack');
  const consumerDirectory = join(temporaryDirectory, 'consumer');
  mkdirSync(packDirectory);
  mkdirSync(consumerDirectory);

  rmSync(join(repository, 'dist'), { recursive: true, force: true });
  runNode([npm, 'pack', '--pack-destination', packDirectory], repository);

  const tarballs = readdirSync(packDirectory).filter((file) => file.endsWith('.tgz'));
  if (tarballs.length !== 1) {
    throw new Error('Expected npm pack to create one tarball');
  }

  writeFileSync(join(consumerDirectory, 'package.json'), JSON.stringify({ private: true, type: 'module' }));
  runNode([
    npm, 'install', '--offline', '--ignore-scripts', '--no-audit', '--no-fund',
    join(packDirectory, tarballs[0]),
  ], consumerDirectory);

  // Bind the check to the tarball install. The fixture imports this exact
  // name; without a consumer-local copy, resolution falls back to an
  // ancestor node_modules and verifies a different package.
  const installedPackage = join(
    consumerDirectory, 'node_modules', '@stephenspage', 'webhook-verify', 'package.json',
  );
  if (!existsSync(installedPackage)) {
    throw new Error('Expected @stephenspage/webhook-verify to be installed in the consumer');
  }
  // Resolution also falls back when only an entry file is missing, so each
  // published entry point must exist in the consumer-local install.
  const installedManifest = JSON.parse(readFileSync(installedPackage, 'utf8'));
  const installedRoot = dirname(installedPackage);
  const entryPoints = new Set([
    installedManifest.exports?.['.']?.types,
    installedManifest.exports?.['.']?.import,
    installedManifest.types,
    installedManifest.main,
  ].filter((entry) => typeof entry === 'string'));
  for (const entryPoint of entryPoints) {
    if (!existsSync(join(installedRoot, entryPoint))) {
      throw new Error(`Expected ${entryPoint} from the installed tarball in the consumer`);
    }
  }

  copyFileSync(join(repository, 'scripts', 'package-consumer.ts'), join(consumerDirectory, 'package-consumer.ts'));
  runNode([
    join(repository, 'node_modules', 'typescript', 'bin', 'tsc'),
    '--strict', '--module', 'NodeNext', '--moduleResolution', 'NodeNext', '--target', 'ES2022',
    '--typeRoots', join(repository, 'node_modules', '@types'), '--types', 'node',
    'package-consumer.ts',
  ], consumerDirectory);
  runNode(['package-consumer.js'], consumerDirectory);
} finally {
  rmSync(temporaryDirectory, { recursive: true, force: true });
}
