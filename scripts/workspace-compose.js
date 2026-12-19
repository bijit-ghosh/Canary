import { readFile, realpath } from 'node:fs/promises';

try {
  const [path, ...extra] = process.argv.slice(2);
  if (!path || extra.length) throw new Error('Usage: node scripts/workspace-compose.js WORKSPACES.json');
  const inventory = JSON.parse(await readFile(path, 'utf8'));
  if (!Array.isArray(inventory) || inventory.length < 2 || inventory.length > 24) {
    throw new Error('Provide 2 to 24 workspace entries.');
  }
  const ports = new Set();
  const names = new Set();
  const files = new Set();
  const volumes = {};
  const services = {};
  for (const entry of inventory) {
    if (!entry || typeof entry.name !== 'string' || !/^[a-z][a-z0-9-]{0,31}$/.test(entry.name) ||
        !Number.isInteger(entry.port) || entry.port < 1024 || entry.port > 65535 ||
        typeof entry.envFile !== 'string' || !/^(?:\/|\.\/)[A-Za-z0-9._/-]+$/.test(entry.envFile) ||
        entry.envFile.split('/').includes('..') || names.has(entry.name) || ports.has(entry.port)) {
      throw new Error('Use unique workspace names, nonprivileged ports, and secret environment files.');
    }
    const envFile = await realpath(entry.envFile);
    if (files.has(envFile)) throw new Error('Each workspace needs its own secret environment file.');
    names.add(entry.name);
    ports.add(entry.port);
    files.add(envFile);
    const volume = entry.name + '-data';
    volumes[volume] = {};
    services[entry.name] = {
      build: '.', init: true, restart: 'unless-stopped', read_only: true, cap_drop: ['ALL'],
      security_opt: ['no-new-privileges:true'], env_file: [envFile],
      environment: { HOST: '0.0.0.0', PORT: '3000', CANARY_DEMO: '0', CANARY_DB: '/data/canary.sqlite' },
      ports: ['127.0.0.1:' + entry.port + ':3000'],
      volumes: [volume + ':/data'],
      networks: [entry.name],
    };
  }
  const networks = Object.fromEntries([...names].map(name => [name, {}]));
  console.log(JSON.stringify({ services, volumes, networks }, null, 2));
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
