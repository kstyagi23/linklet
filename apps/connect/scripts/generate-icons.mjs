import { createRequire } from 'node:module';
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const directory = fileURLToPath(new URL('../src-tauri/icons/', import.meta.url));
const result = spawnSync(process.execPath, [require.resolve('@tauri-apps/cli/tauri.js'), 'icon', `${directory}icon.svg`, '--output', directory, ...[32, 128, 256, 512].flatMap(size => ['--png', String(size)])], { stdio: 'inherit' });
if (result.status !== 0) process.exit(result.status ?? 1);

// Desktop-only containers. Avoid the Tauri default generator's Android/iOS assets.
const png128 = readFileSync(`${directory}128x128.png`);
const png256 = readFileSync(`${directory}256x256.png`);
const png512 = readFileSync(`${directory}512x512.png`);
writeFileSync(`${directory}128x128@2x.png`, png256);
writeFileSync(`${directory}icon.png`, png512);

const ico = Buffer.alloc(22);
ico.writeUInt16LE(1, 2);
ico.writeUInt16LE(1, 4);
ico.writeUInt16LE(1, 10);
ico.writeUInt16LE(32, 12);
ico.writeUInt32LE(png256.length, 14);
ico.writeUInt32LE(22, 18);
writeFileSync(`${directory}icon.ico`, Buffer.concat([ico, png256]));

const chunks = [['ic07', png128], ['ic08', png256], ['ic09', png512]].map(([type, bytes]) => {
  const header = Buffer.alloc(8);
  header.write(type, 0, 'ascii');
  header.writeUInt32BE(bytes.length + 8, 4);
  return Buffer.concat([header, bytes]);
});
const icns = Buffer.alloc(8);
icns.write('icns', 0, 'ascii');
icns.writeUInt32BE(8 + chunks.reduce((sum, chunk) => sum + chunk.length, 0), 4);
writeFileSync(`${directory}icon.icns`, Buffer.concat([icns, ...chunks]));
