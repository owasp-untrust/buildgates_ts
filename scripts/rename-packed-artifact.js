import { readFile, readdir, rename, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const packageDirectory = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const packageJsonPath = path.join(packageDirectory, 'package.json');
const packageJsonText = await readFile(packageJsonPath, 'utf8');
const packageInfo = JSON.parse(packageJsonText);
const artifactPrefix = `${packageInfo.name.replace(/^@/u, '').replace('/', '-')}-`;
const expectedName = `${artifactPrefix}${packageInfo.version}.tgz`;
const configuredDestination = process.env.npm_config_pack_destination;
const searchDirectories = new Set([
  configuredDestination ? path.resolve(packageDirectory, configuredDestination) : packageDirectory,
  packageDirectory,
  path.join(packageDirectory, '.artifacts'),
]);

for (const directory of searchDirectories) {
  const artifacts = [];
  for (const name of await readdir(directory)) {
    if (!name.startsWith(artifactPrefix) || !name.endsWith('.tgz')) continue;
    const artifactPath = path.join(directory, name);
    artifacts.push({ path: artifactPath, modifiedAt: (await stat(artifactPath)).mtimeMs });
  }
  artifacts.sort((left, right) => right.modifiedAt - left.modifiedAt);
  const newestArtifact = artifacts.at(0);
  if (!newestArtifact) continue;
  const expectedPath = path.join(directory, expectedName);
  if (newestArtifact.path !== expectedPath) await rename(newestArtifact.path, expectedPath);
  break;
}
