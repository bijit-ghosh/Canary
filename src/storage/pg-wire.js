import { createHash, createHmac, pbkdf2Sync, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isIP, connect as netConnect } from 'node:net';
import { checkServerIdentity, connect as tlsConnect } from 'node:tls';

// A small PostgreSQL wire-protocol (v3) client with no dependencies. It supports the subset Canary
// needs: password, MD5 and SCRAM-SHA-256 authentication, TLS, the simple query protocol for
// schema scripts, and the extended protocol with cached named statements and text parameters.
// Values are decoded the way node:sqlite returns them: integers, floats and numerics as numbers,
// booleans as 1 or 0, everything else as text.

const numericTypes = new Set([20, 21, 23, 26, 700, 701, 1700]);
const booleanType = 16;

export class PostgresError extends Error {
  constructor(fields) {
    super(fields.M ?? 'PostgreSQL error');
    this.name = 'PostgresError';
    this.code = fields.C;
    this.detail = fields.D;
    this.severity = fields.S;
  }
}

export function parseConnectionString(url) {
  // An empty host (postgres://user@/db?host=/socket/dir) is valid libpq syntax but not a valid URL.
  const parsed = new URL(url.replace(/^(postgres(?:ql)?:\/\/(?:[^/@]*@)?)\//, '$1localhost/'));
  if (!['postgres:', 'postgresql:'].includes(parsed.protocol)) throw new Error('Use a postgres:// connection string.');
  const sslmode = parsed.searchParams.get('sslmode') ?? 'prefer';
  if (!['disable', 'prefer', 'require', 'verify-ca', 'verify-full'].includes(sslmode)) throw new Error('Unsupported sslmode ' + sslmode + '.');
  const connectTimeout = Number(parsed.searchParams.get('connect_timeout') || 10);
  if (!Number.isFinite(connectTimeout) || connectTimeout <= 0) throw new Error('connect_timeout must be a positive number of seconds.');
  // libpq style: ?host=/var/run/postgresql selects a Unix-domain socket directory.
  const socketDirectory = parsed.searchParams.get('host');
  return {
    host: socketDirectory ?? decodeURIComponent(parsed.hostname || 'localhost').replace(/^\[|\]$/g, ''),
    port: Number(parsed.port || 5432),
    user: decodeURIComponent(parsed.username || process.env.PGUSER || 'postgres'),
    password: parsed.password ? decodeURIComponent(parsed.password) : process.env.PGPASSWORD ?? '',
    database: decodeURIComponent(parsed.pathname.replace(/^\//, '') || parsed.username || 'postgres'),
    sslmode,
    sslrootcert: parsed.searchParams.get('sslrootcert'),
    // libpq's connect_timeout, in seconds. Canary defaults to 10 so an unreachable server fails promptly.
    connectTimeoutMs: connectTimeout * 1000,
  };
}

const int32 = value => { const buffer = Buffer.alloc(4); buffer.writeInt32BE(value); return buffer; };
const int16 = value => { const buffer = Buffer.alloc(2); buffer.writeInt16BE(value); return buffer; };
const cstring = value => Buffer.concat([Buffer.from(value, 'utf8'), Buffer.from([0])]);
const message = (type, ...parts) => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from(type, 'ascii'), int32(body.length + 4), body]);
};

// Connect and authenticate, or fail within the connect timeout: a server that never answers, or
// hangs up during the handshake, must not leave the caller waiting.
export async function connectPostgres(config, options = {}) {
  const timeoutMs = options.connectTimeoutMs ?? config.connectTimeoutMs ?? 10_000;
  const sockets = [];
  const timer = setTimeout(() => {
    const error = Object.assign(new Error('Connecting to PostgreSQL timed out after ' + timeoutMs + ' ms.'), { code: 'ETIMEDOUT' });
    for (const socket of sockets) socket.destroy(error);
  }, timeoutMs);
  try {
    return await establish(config, options, sockets);
  } finally {
    clearTimeout(timer);
  }
}

async function establish(config, { statementCacheSize = 500 }, sockets) {
  let socket = await new Promise((resolve, reject) => {
    const raw = config.host.startsWith('/')
      ? netConnect({ path: config.host.replace(/\/$/, '') + '/.s.PGSQL.' + config.port })
      : netConnect({ host: config.host, port: config.port });
    sockets.push(raw);
    raw.once('connect', () => resolve(raw));
    raw.once('error', reject);
  });
  socket.setNoDelay(true);

  if (config.sslmode !== 'disable' && !config.host.startsWith('/')) {
    socket.write(Buffer.concat([int32(8), int32(80877103)]));
    const answer = await new Promise((resolve, reject) => {
      socket.once('data', data => resolve(String.fromCharCode(data[0])));
      socket.once('error', reject);
      socket.once('close', () => reject(new Error('The PostgreSQL connection closed during TLS negotiation.')));
    });
    if (answer === 'S') {
      const verify = config.sslmode === 'verify-ca' || config.sslmode === 'verify-full';
      socket = await new Promise((resolve, reject) => {
        // TLS over an existing socket would otherwise check the certificate against "localhost";
        // verify-full checks it against the configured host, verify-ca checks only the chain.
        const secure = tlsConnect({ socket, ...(isIP(config.host) ? {} : { servername: config.host }), rejectUnauthorized: verify,
          ...(config.sslrootcert ? { ca: readFileSync(config.sslrootcert) } : {}),
          checkServerIdentity: (_, certificate) => config.sslmode === 'verify-full' ? checkServerIdentity(config.host, certificate) : undefined });
        sockets.push(secure);
        secure.once('secureConnect', () => resolve(secure));
        secure.once('error', reject);
      });
    } else if (config.sslmode !== 'prefer') {
      socket.destroy();
      throw new Error('The PostgreSQL server does not offer TLS, but sslmode=' + config.sslmode + ' requires it.');
    }
  }

  // Incoming message queue.
  let buffered = Buffer.alloc(0);
  const queue = [];
  let waiting = null;
  let failure = null;
  socket.on('data', data => {
    buffered = buffered.length ? Buffer.concat([buffered, data]) : data;
    while (buffered.length >= 5) {
      const length = buffered.readInt32BE(1);
      if (buffered.length < length + 1) break;
      queue.push({ type: String.fromCharCode(buffered[0]), body: buffered.subarray(5, length + 1) });
      buffered = buffered.subarray(length + 1);
    }
    if (waiting && queue.length) { const resolve = waiting; waiting = null; resolve(); }
  });
  const closed = error => {
    failure ??= error ?? new Error('The PostgreSQL connection closed.');
    if (waiting) { const resolve = waiting; waiting = null; resolve(); }
  };
  socket.on('error', closed);
  socket.on('close', () => closed());

  async function next() {
    while (!queue.length) {
      if (failure) throw failure;
      await new Promise(resolve => { waiting = resolve; });
    }
    const item = queue.shift();
    if (item.type === 'N' || item.type === 'S' || item.type === 'K' || item.type === 'A') return next();
    return item;
  }
  const errorFields = body => {
    const fields = {};
    let offset = 0;
    while (offset < body.length && body[offset] !== 0) {
      const code = String.fromCharCode(body[offset]);
      const end = body.indexOf(0, offset + 1);
      fields[code] = body.toString('utf8', offset + 1, end);
      offset = end + 1;
    }
    return fields;
  };

  // Startup and authentication.
  const startup = Buffer.concat([int32(196608), cstring('user'), cstring(config.user), cstring('database'), cstring(config.database),
    cstring('client_encoding'), cstring('UTF8'), cstring('application_name'), cstring('canary'), Buffer.from([0])]);
  socket.write(Buffer.concat([int32(startup.length + 4), startup]));
  let scram = null;
  for (;;) {
    const { type, body } = await next();
    if (type === 'E') { socket.destroy(); throw new PostgresError(errorFields(body)); }
    if (type === 'Z') break;
    if (type !== 'R') continue;
    const code = body.readInt32BE(0);
    if (code === 0) continue;
    if (code === 3) {
      socket.write(message('p', cstring(config.password)));
    } else if (code === 5) {
      const inner = createHash('md5').update(config.password + config.user).digest('hex');
      const outer = 'md5' + createHash('md5').update(Buffer.concat([Buffer.from(inner), body.subarray(4, 8)])).digest('hex');
      socket.write(message('p', cstring(outer)));
    } else if (code === 10) {
      const mechanisms = body.toString('utf8', 4).split('\0').filter(Boolean);
      if (!mechanisms.includes('SCRAM-SHA-256')) throw new Error('The server offers no supported SASL mechanism.');
      const nonce = randomBytes(18).toString('base64');
      const clientFirstBare = 'n=,r=' + nonce;
      const first = Buffer.from('n,,' + clientFirstBare);
      socket.write(message('p', cstring('SCRAM-SHA-256'), int32(first.length), first));
      scram = { nonce, clientFirstBare };
    } else if (code === 11) {
      const serverFirst = body.toString('utf8', 4);
      const attributes = Object.fromEntries(serverFirst.split(',').map(part => [part[0], part.slice(2)]));
      if (!attributes.r?.startsWith(scram.nonce)) throw new Error('SCRAM server nonce does not extend the client nonce.');
      const salted = pbkdf2Sync(config.password.normalize('NFKC'), Buffer.from(attributes.s, 'base64'), Number(attributes.i), 32, 'sha256');
      const clientKey = createHmac('sha256', salted).update('Client Key').digest();
      const storedKey = createHash('sha256').update(clientKey).digest();
      const withoutProof = 'c=biws,r=' + attributes.r;
      const authMessage = scram.clientFirstBare + ',' + serverFirst + ',' + withoutProof;
      const signature = createHmac('sha256', storedKey).update(authMessage).digest();
      const proof = Buffer.from(clientKey.map((byte, index) => byte ^ signature[index]));
      scram.expected = createHmac('sha256', createHmac('sha256', salted).update('Server Key').digest()).update(authMessage).digest();
      socket.write(message('p', Buffer.from(withoutProof + ',p=' + proof.toString('base64'))));
    } else if (code === 12) {
      const verifier = Buffer.from(body.toString('utf8', 4).replace(/^v=/, ''), 'base64');
      if (!scram?.expected || verifier.length !== scram.expected.length || !timingSafeEqual(verifier, scram.expected)) {
        socket.destroy();
        throw new Error('The PostgreSQL server failed SCRAM verification.');
      }
    } else {
      socket.destroy();
      throw new Error('Unsupported PostgreSQL authentication method ' + code + '.');
    }
  }

  function decodeRow(fields, body) {
    const row = {};
    let offset = 2;
    for (const field of fields) {
      const length = body.readInt32BE(offset);
      offset += 4;
      let value = null;
      if (length >= 0) {
        const text = body.toString('utf8', offset, offset + length);
        offset += length;
        value = field.type === booleanType ? (text === 't' ? 1 : 0) : numericTypes.has(field.type) ? Number(text) : text;
      }
      if (field.name !== 'rowid') row[field.name] = value;
    }
    return row;
  }
  function decodeFields(body) {
    const count = body.readInt16BE(0);
    const fields = [];
    let offset = 2;
    for (let index = 0; index < count; index++) {
      const end = body.indexOf(0, offset);
      const name = body.toString('utf8', offset, end);
      offset = end + 1;
      fields.push({ name, type: body.readInt32BE(offset + 6) });
      offset += 18;
    }
    return fields;
  }

  // Simple query protocol: runs one or more statements, returns nothing.
  async function exec(text) {
    socket.write(message('Q', cstring(text)));
    let error = null;
    for (;;) {
      const { type, body } = await next();
      if (type === 'E') error ??= new PostgresError(errorFields(body));
      if (type === 'Z') break;
    }
    if (error) throw error;
  }

  const statements = new Map();
  let counter = 0;
  // Extended protocol with a cached named statement. Parameters are sent as text with unspecified
  // types, so the server infers each type from its context, as SQLite's type affinity would.
  async function query(text, params = []) {
    const cached = statements.get(text);
    let name = cached?.name;
    const parts = [];
    const fresh = !cached;
    if (fresh) {
      if (statements.size >= statementCacheSize) {
        const [oldText, old] = statements.entries().next().value;
        statements.delete(oldText);
        parts.push(message('C', Buffer.from('S'), cstring(old.name)));
      }
      name = 's' + (++counter);
      parts.push(message('P', cstring(name), cstring(text), int16(0)), message('D', Buffer.from('S'), cstring(name)));
    }
    const values = params.map(value => {
      if (value === null || value === undefined) return int32(-1);
      const bytes = Buffer.from(typeof value === 'string' ? value : String(value), 'utf8');
      return Buffer.concat([int32(bytes.length), bytes]);
    });
    // The statement's row description is fetched once, when it is prepared, and reused after that.
    parts.push(message('B', cstring(''), cstring(name), int16(0), int16(params.length), ...values, int16(0)),
      message('E', cstring(''), int32(0)), message('S'));
    socket.write(Buffer.concat(parts));
    let fields = cached?.fields ?? [];
    const rows = [];
    let error = null;
    let changes = 0;
    for (;;) {
      const { type, body } = await next();
      if (type === 'E') error ??= new PostgresError(errorFields(body));
      else if (type === 'T') fields = decodeFields(body);
      else if (type === 'D') rows.push(decodeRow(fields, body));
      else if (type === 'C') changes = Number(/ (\d+)$/.exec(body.toString('utf8', 0, body.length - 1))?.[1] ?? 0);
      else if (type === 'Z') break;
    }
    if (error) {
      if (fresh) statements.delete(text);
      throw error;
    }
    if (fresh) statements.set(text, { name, fields });
    rows.changes = changes;
    return rows;
  }

  async function close() {
    if (failure) return;
    socket.end(message('X'));
    await new Promise(resolve => { socket.once('close', resolve); setTimeout(resolve, 1000).unref(); });
  }

  return { exec, query, close, get broken() { return failure !== null; } };
}
