import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';

// SCIM 2.0 provisioning (RFC 7643 and RFC 7644) for the people who use Canary. An identity
// provider pushes users and groups here. Membership of a configured role group gives a user one
// Canary role; deactivating or deleting the user, or removing them from the group, ends their
// access at their next request. Journal entries record who was provisioned and when, without
// names or email addresses, because the journal cannot be edited later.

const userSchema = 'urn:ietf:params:scim:schemas:core:2.0:User';
const groupSchema = 'urn:ietf:params:scim:schemas:core:2.0:Group';
const listSchema = 'urn:ietf:params:scim:api:messages:2.0:ListResponse';
const patchSchema = 'urn:ietf:params:scim:api:messages:2.0:PatchOp';
const errorSchema = 'urn:ietf:params:scim:api:messages:2.0:Error';
export const humanRoles = ['operator', 'verifier', 'auditor', 'researcher'];
const defaultRoleGroups = Object.fromEntries(humanRoles.map(role => ['canary-' + role, role]));
const userNamePattern = /^[A-Za-z0-9][A-Za-z0-9_.@+-]{0,127}$/;
const maxBody = 65_536;
const maxPage = 200;

export class ScimError extends Error {
  constructor(status, detail, scimType) {
    super(detail);
    this.status = status;
    this.scimType = scimType;
  }
}
const invalid = (detail, scimType = 'invalidValue') => new ScimError(400, detail, scimType);

/** Parse CANARY_SCIM_TOKEN and CANARY_SCIM_ROLE_GROUPS. Returns null when SCIM is not configured. */
export function scimConfig(env) {
  const token = env.CANARY_SCIM_TOKEN;
  if (!token) return null;
  if (token.length < 32) throw new Error('CANARY_SCIM_TOKEN must be at least 32 characters.');
  let roleGroups = defaultRoleGroups;
  if (env.CANARY_SCIM_ROLE_GROUPS) {
    try { roleGroups = JSON.parse(env.CANARY_SCIM_ROLE_GROUPS); } catch { roleGroups = null; }
    if (!roleGroups || typeof roleGroups !== 'object' || Array.isArray(roleGroups) || !Object.keys(roleGroups).length ||
        Object.entries(roleGroups).some(([group, role]) => !group.trim() || group.length > 256 || !humanRoles.includes(role))) {
      throw new Error('CANARY_SCIM_ROLE_GROUPS must map group display names to ' + humanRoles.join(', ') + '.');
    }
  }
  return {
    digest: createHash('sha256').update(token).digest(),
    roleGroups: new Map(Object.entries(roleGroups).map(([group, role]) => [group.toLowerCase(), role])),
    baseUrl: (env.CANARY_PUBLIC_URL ?? '').replace(/\/$/, ''),
  };
}

const text = (value, name, max = 256) => {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string' || value.length > max) throw invalid(name + ' must be a string of at most ' + max + ' characters.');
  return value;
};
const flag = value => {
  if (typeof value === 'boolean') return value;
  if (typeof value === 'string' && /^(true|false)$/i.test(value)) return value.toLowerCase() === 'true';
  throw invalid('active must be a boolean.');
};

export function scimDirectory({ db, sql, record, now, config }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS scim_users (
      id TEXT PRIMARY KEY, user_name TEXT NOT NULL, user_name_key TEXT NOT NULL UNIQUE, external_id TEXT,
      display_name TEXT, attributes TEXT NOT NULL, active INTEGER NOT NULL, version INTEGER NOT NULL,
      created_at TEXT NOT NULL, updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS scim_groups (
      id TEXT PRIMARY KEY, display_name TEXT NOT NULL, display_key TEXT NOT NULL UNIQUE, external_id TEXT,
      version INTEGER NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS scim_members (
      group_id TEXT NOT NULL REFERENCES scim_groups(id), user_id TEXT NOT NULL REFERENCES scim_users(id),
      PRIMARY KEY (group_id, user_id)
    );
  `);

  const location = (type, id) => config.baseUrl + '/scim/v2/' + type + '/' + id;
  const meta = (type, row) => ({ resourceType: type === 'Users' ? 'User' : 'Group', created: row.created_at,
    lastModified: row.updated_at, location: location(type, row.id), version: 'W/"' + row.version + '"' });

  /** The Canary role a user holds through group membership: null, a role, or a conflict. */
  function access(userId) {
    const user = sql('SELECT id, user_name, active FROM scim_users WHERE id = ?').get(userId);
    if (!user) return { user: null, role: null, roles: [] };
    const groups = sql(`SELECT scim_groups.display_key FROM scim_members JOIN scim_groups ON scim_groups.id = scim_members.group_id
      WHERE scim_members.user_id = ?`).all(userId);
    const roles = [...new Set(groups.map(group => config.roleGroups.get(group.display_key)).filter(Boolean))].sort();
    return { user, roles, role: user.active && roles.length === 1 ? roles[0] : null };
  }

  function userResource(row) {
    const groups = sql(`SELECT scim_groups.id, scim_groups.display_name FROM scim_members
      JOIN scim_groups ON scim_groups.id = scim_members.group_id WHERE scim_members.user_id = ? ORDER BY scim_groups.display_name`).all(row.id);
    const attributes = JSON.parse(row.attributes);
    return { schemas: [userSchema], id: row.id, ...(row.external_id ? { externalId: row.external_id } : {}),
      userName: row.user_name, ...(row.display_name ? { displayName: row.display_name } : {}), ...attributes,
      active: Boolean(row.active), groups: groups.map(group => ({ value: group.id, display: group.display_name,
        $ref: location('Groups', group.id) })), meta: meta('Users', row) };
  }
  function groupResource(row) {
    const members = sql(`SELECT scim_users.id, scim_users.user_name FROM scim_members
      JOIN scim_users ON scim_users.id = scim_members.user_id WHERE scim_members.group_id = ? ORDER BY scim_users.user_name`).all(row.id);
    return { schemas: [groupSchema], id: row.id, ...(row.external_id ? { externalId: row.external_id } : {}),
      displayName: row.display_name, members: members.map(member => ({ value: member.id, display: member.user_name,
        $ref: location('Users', member.id) })), meta: meta('Groups', row) };
  }

  // Accepted user attributes beyond userName, externalId, displayName and active.
  function userAttributes(input, base = {}) {
    const attributes = { ...base };
    if (input.name !== undefined) {
      if (input.name === null) delete attributes.name;
      else if (typeof input.name !== 'object' || Array.isArray(input.name)) throw invalid('name must be an object.');
      else {
        const name = {};
        for (const part of ['formatted', 'familyName', 'givenName', 'middleName']) {
          const value = text(input.name[part], 'name.' + part);
          if (value) name[part] = value;
        }
        attributes.name = name;
      }
    }
    if (input.emails !== undefined) {
      if (input.emails === null) delete attributes.emails;
      else if (!Array.isArray(input.emails) || input.emails.length > 10) throw invalid('emails must be an array of at most 10 entries.');
      else attributes.emails = input.emails.map(email => ({ value: text(email?.value, 'emails.value'),
        ...(email?.type ? { type: text(email.type, 'emails.type', 32) } : {}), ...(email?.primary === true ? { primary: true } : {}) }));
    }
    return attributes;
  }

  function writeUser(id, input, existing) {
    const userName = text(input.userName ?? existing?.user_name, 'userName', 128);
    if (!userName || !userNamePattern.test(userName)) {
      throw invalid('userName must be 1 to 128 characters: letters, digits and _ . @ + -, starting with a letter or digit.');
    }
    const key = userName.toLowerCase();
    const clash = sql('SELECT id FROM scim_users WHERE user_name_key = ?').get(key);
    if (clash && clash.id !== id) throw new ScimError(409, 'A user with this userName already exists.', 'uniqueness');
    const externalId = input.externalId !== undefined ? text(input.externalId, 'externalId') : existing?.external_id ?? null;
    const displayName = input.displayName !== undefined ? text(input.displayName, 'displayName') : existing?.display_name ?? null;
    const active = input.active !== undefined ? flag(input.active) : existing ? Boolean(existing.active) : true;
    const attributes = JSON.stringify(userAttributes(input, existing ? JSON.parse(existing.attributes) : {}));
    const at = now();
    const row = existing
      ? sql(`UPDATE scim_users SET user_name = ?, user_name_key = ?, external_id = ?, display_name = ?, attributes = ?,
          active = ?, version = version + 1, updated_at = ? WHERE id = ? RETURNING *`)
        .get(userName, key, externalId, displayName, attributes, active ? 1 : 0, at, id)
      : sql('INSERT INTO scim_users VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?) RETURNING *')
        .get(id, userName, key, externalId, displayName, attributes, active ? 1 : 0, at, at);
    if (!existing) record('scim', 'scim.user_provisioned', { id, userName, active });
    else if (Boolean(existing.active) !== active || existing.user_name !== userName) {
      record('scim', active ? 'scim.user_updated' : 'scim.user_deactivated',
        { id, userName, active, ...(existing.user_name !== userName ? { previousUserName: existing.user_name } : {}) });
    }
    return row;
  }

  function setMembers(group, userIds, mode) {
    const ids = [...new Set(userIds)];
    // Removing someone who is already gone is not an error: identity providers retry removals.
    if (mode !== 'remove') {
      for (const userId of ids) {
        if (!sql('SELECT 1 FROM scim_users WHERE id = ?').get(userId)) throw invalid('Unknown member ' + userId + '.', 'invalidValue');
      }
    }
    const before = sql('SELECT user_id FROM scim_members WHERE group_id = ?').all(group.id).map(row => row.user_id);
    const after = mode === 'replace' ? ids : mode === 'add' ? [...new Set([...before, ...ids])] : before.filter(id => !ids.includes(id));
    const added = after.filter(id => !before.includes(id));
    const removed = before.filter(id => !after.includes(id));
    for (const userId of removed) sql('DELETE FROM scim_members WHERE group_id = ? AND user_id = ?').run(group.id, userId);
    for (const userId of added) sql('INSERT INTO scim_members VALUES (?, ?)').run(group.id, userId);
    if (added.length || removed.length) {
      record('scim', 'scim.group_membership_changed', { group: group.id, displayName: group.display_name,
        role: config.roleGroups.get(group.display_key) ?? null, added, removed });
    }
  }

  function writeGroup(id, input, existing) {
    const displayName = text(input.displayName ?? existing?.display_name, 'displayName');
    if (!displayName?.trim()) throw invalid('displayName is required.');
    const key = displayName.toLowerCase();
    const clash = sql('SELECT id FROM scim_groups WHERE display_key = ?').get(key);
    if (clash && clash.id !== id) throw new ScimError(409, 'A group with this displayName already exists.', 'uniqueness');
    const externalId = input.externalId !== undefined ? text(input.externalId, 'externalId') : existing?.external_id ?? null;
    const at = now();
    const row = existing
      ? sql('UPDATE scim_groups SET display_name = ?, display_key = ?, external_id = ?, version = version + 1, updated_at = ? WHERE id = ? RETURNING *')
        .get(displayName, key, externalId, at, id)
      : sql('INSERT INTO scim_groups VALUES (?, ?, ?, ?, 1, ?, ?) RETURNING *').get(id, displayName, key, externalId, at, at);
    if (!existing || existing.display_key !== key) {
      record('scim', existing ? 'scim.group_renamed' : 'scim.group_created',
        { id, displayName, role: config.roleGroups.get(key) ?? null });
    }
    return row;
  }

  const memberIds = value => {
    if (!Array.isArray(value)) throw invalid('members must be an array.');
    return value.map(member => {
      if (typeof member?.value !== 'string') throw invalid('Each member needs a value.');
      return member.value;
    });
  };

  // filter=attribute eq "value" on the attributes identity providers query before writing.
  function parseFilter(filter, attributes) {
    if (!filter) return null;
    const match = /^\s*([A-Za-z.]+)\s+eq\s+"((?:[^"\\]|\\.)*)"\s*$/i.exec(filter);
    const attribute = match && attributes[match[1].toLowerCase()];
    if (!attribute) throw invalid('Supported filters: ' + Object.keys(attributes).join(', ') + ' with eq.', 'invalidFilter');
    return { ...attribute, value: match[2].replace(/\\(.)/g, '$1') };
  }

  function list(type, url) {
    const startIndex = Math.max(1, Number.parseInt(url.searchParams.get('startIndex') ?? '1', 10) || 1);
    const count = Math.min(maxPage, Math.max(0, Number.parseInt(url.searchParams.get('count') ?? String(maxPage), 10) || 0));
    const users = type === 'Users';
    const filter = parseFilter(url.searchParams.get('filter'), users
      ? { username: { column: 'user_name_key', fold: true }, externalid: { column: 'external_id' } }
      : { displayname: { column: 'display_key', fold: true }, externalid: { column: 'external_id' } });
    const table = users ? 'scim_users' : 'scim_groups';
    const where = filter ? ' WHERE ' + filter.column + ' = ?' : '';
    const args = filter ? [filter.fold ? filter.value.toLowerCase() : filter.value] : [];
    const total = sql('SELECT COUNT(*) AS total FROM ' + table + where).get(...args).total;
    const rows = count ? sql('SELECT * FROM ' + table + where + ' ORDER BY created_at, id LIMIT ? OFFSET ?').all(...args, count, startIndex - 1) : [];
    return { schemas: [listSchema], totalResults: total, startIndex, itemsPerPage: rows.length,
      Resources: rows.map(users ? userResource : groupResource) };
  }

  function patchUser(row, operations) {
    const input = {};
    for (const operation of operations) {
      const op = String(operation?.op ?? '').toLowerCase();
      if (!['add', 'replace', 'remove'].includes(op)) throw invalid('Unsupported patch op.', 'invalidSyntax');
      const path = typeof operation.path === 'string' ? operation.path.trim() : null;
      if (!path) {
        if (op === 'remove' || !operation.value || typeof operation.value !== 'object') throw invalid('A patch without a path needs an object value.', 'invalidSyntax');
        Object.assign(input, operation.value);
        continue;
      }
      const lower = path.toLowerCase();
      const value = op === 'remove' ? null : operation.value;
      if (['active', 'username', 'displayname', 'externalid'].includes(lower)) {
        if (lower === 'active' && op === 'remove') throw invalid('active cannot be removed.', 'mutability');
        if (lower === 'username' && op === 'remove') throw invalid('userName cannot be removed.', 'mutability');
        input[{ active: 'active', username: 'userName', displayname: 'displayName', externalid: 'externalId' }[lower]] = value;
      } else if (lower.startsWith('name.')) {
        input.name = { ...(input.name ?? JSON.parse(row.attributes).name ?? {}), [path.slice(5)]: value ?? undefined };
      } else if (lower === 'emails' || /^emails\[type eq "work"\]\.value$/i.test(path)) {
        input.emails = lower === 'emails' ? value : value === null ? null : [{ value, type: 'work', primary: true }];
      }
      // Other attributes (enterprise extension fields, phone numbers) are not used by Canary and are ignored.
    }
    return input;
  }

  function patchGroup(row, operations) {
    let input = {};
    for (const operation of operations) {
      const op = String(operation?.op ?? '').toLowerCase();
      if (!['add', 'replace', 'remove'].includes(op)) throw invalid('Unsupported patch op.', 'invalidSyntax');
      const path = typeof operation.path === 'string' ? operation.path.trim() : null;
      const single = path && /^members\[value eq "([^"]+)"\]$/i.exec(path);
      if (single) {
        if (op !== 'remove') throw invalid('Only remove is supported on a filtered members path.', 'invalidPath');
        setMembers(row, [single[1]], 'remove');
      } else if (path?.toLowerCase() === 'members') {
        if (op === 'remove' && operation.value === undefined) setMembers(row, [], 'replace');
        else setMembers(row, memberIds(operation.value), op === 'add' ? 'add' : op === 'remove' ? 'remove' : 'replace');
      } else if (!path || ['displayname', 'externalid'].includes(path.toLowerCase())) {
        const value = path ? { [path.toLowerCase() === 'displayname' ? 'displayName' : 'externalId']: op === 'remove' ? null : operation.value } : operation.value;
        if (!value || typeof value !== 'object') throw invalid('A patch without a path needs an object value.', 'invalidSyntax');
        const { members, id: _id, ...rest } = value;
        if (members !== undefined) setMembers(row, memberIds(members), op === 'add' ? 'add' : 'replace');
        input = { ...input, ...rest };
      } else {
        throw invalid('Unsupported group patch path ' + path + '.', 'invalidPath');
      }
    }
    return input;
  }

  const discovery = {
    ServiceProviderConfig: () => ({
      schemas: ['urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig'],
      documentationUri: 'https://github.com/bijit-ghosh/Canary/blob/main/docs/sso.md',
      patch: { supported: true }, bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
      filter: { supported: true, maxResults: maxPage }, changePassword: { supported: false },
      sort: { supported: false }, etag: { supported: false },
      authenticationSchemes: [{ type: 'oauthbearertoken', name: 'Bearer token', description: 'CANARY_SCIM_TOKEN', primary: true }],
    }),
    ResourceTypes: () => ({ schemas: [listSchema], totalResults: 2, startIndex: 1, itemsPerPage: 2, Resources: [
      { schemas: ['urn:ietf:params:scim:schemas:core:2.0:ResourceType'], id: 'User', name: 'User', endpoint: '/Users', schema: userSchema },
      { schemas: ['urn:ietf:params:scim:schemas:core:2.0:ResourceType'], id: 'Group', name: 'Group', endpoint: '/Groups', schema: groupSchema },
    ] }),
    Schemas: () => ({ schemas: [listSchema], totalResults: 2, startIndex: 1, itemsPerPage: 2, Resources: [
      { id: userSchema, name: 'User', attributes: ['userName', 'externalId', 'displayName', 'name', 'emails', 'active', 'groups'].map(name => ({ name })) },
      { id: groupSchema, name: 'Group', attributes: ['displayName', 'externalId', 'members'].map(name => ({ name })) },
    ] }),
  };

  function route(method, path, url, body) {
    const [, type, id, extra] = path.split('/').slice(2);
    if (extra !== undefined) throw new ScimError(404, 'Unknown SCIM endpoint.');
    if (method === 'GET' && discovery[type] && !id) return { status: 200, body: discovery[type]() };
    if (type !== 'Users' && type !== 'Groups') throw new ScimError(404, 'Unknown SCIM endpoint.');
    const users = type === 'Users';
    const table = users ? 'scim_users' : 'scim_groups';
    const resource = users ? userResource : groupResource;
    if (!id) {
      if (method === 'GET') return { status: 200, body: list(type, url) };
      if (method !== 'POST') throw new ScimError(405, 'Use GET or POST on ' + type + '.');
      const created = users ? writeUser(randomUUID(), body, null) : writeGroup(randomUUID(), body, null);
      if (!users && body.members !== undefined) setMembers(created, memberIds(body.members), 'replace');
      return { status: 201, body: resource(sql('SELECT * FROM ' + table + ' WHERE id = ?').get(created.id)), location: location(type, created.id) };
    }
    const row = sql('SELECT * FROM ' + table + ' WHERE id = ?').get(id);
    if (!row) throw new ScimError(404, (users ? 'User ' : 'Group ') + id + ' not found.');
    if (method === 'GET') return { status: 200, body: resource(row) };
    if (method === 'DELETE') {
      sql('DELETE FROM scim_members WHERE ' + (users ? 'user_id' : 'group_id') + ' = ?').run(id);
      sql('DELETE FROM ' + table + ' WHERE id = ?').run(id);
      record('scim', users ? 'scim.user_deleted' : 'scim.group_deleted', users ? { id, userName: row.user_name } : { id, displayName: row.display_name });
      return { status: 204 };
    }
    if (method === 'PUT') {
      if (users) {
        // PUT replaces the resource: attributes it omits are cleared, apart from active, which
        // identity providers often omit and which must not silently reactivate or disable anyone.
        writeUser(id, { name: null, emails: null, externalId: null, displayName: null, ...body }, row);
      } else {
        writeGroup(id, { externalId: null, ...body }, row);
        if (body.members !== undefined) setMembers(row, memberIds(body.members), 'replace');
      }
      return { status: 200, body: resource(sql('SELECT * FROM ' + table + ' WHERE id = ?').get(id)) };
    }
    if (method === 'PATCH') {
      if (!Array.isArray(body.schemas) || !body.schemas.includes(patchSchema) || !Array.isArray(body.Operations) || !body.Operations.length) {
        throw invalid('Send a PatchOp with Operations.', 'invalidSyntax');
      }
      if (users) {
        const input = patchUser(row, body.Operations);
        if (Object.keys(input).length) writeUser(id, input, row);
      } else {
        const input = patchGroup(row, body.Operations);
        const current = sql('SELECT * FROM scim_groups WHERE id = ?').get(id);
        if (Object.keys(input).length) writeGroup(id, input, current);
      }
      return { status: 200, body: resource(sql('SELECT * FROM ' + table + ' WHERE id = ?').get(id)) };
    }
    throw new ScimError(405, 'Unsupported method.');
  }

  function authorized(header) {
    const token = header?.match(/^Bearer (.+)$/i)?.[1];
    if (!token) return false;
    return timingSafeEqual(createHash('sha256').update(token).digest(), config.digest);
  }

  /** Read and authorize a SCIM request, then run it inside `transaction`. */
  async function handle(request, url, transaction) {
    if (!authorized(request.headers.authorization)) throw new ScimError(401, 'A valid SCIM bearer token is required.');
    let body = {};
    if (['POST', 'PUT', 'PATCH'].includes(request.method)) {
      const type = request.headers['content-type']?.split(';')[0].trim();
      if (type !== 'application/scim+json' && type !== 'application/json') throw new ScimError(415, 'Use application/scim+json.');
      const chunks = [];
      let size = 0;
      for await (const chunk of request) {
        size += chunk.length;
        if (size > maxBody) throw new ScimError(413, 'Request body exceeds 64 KiB.', 'tooMany');
        chunks.push(chunk);
      }
      try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { throw invalid('Invalid JSON.', 'invalidSyntax'); }
      if (!body || typeof body !== 'object' || Array.isArray(body)) throw invalid('Expected a JSON object.', 'invalidSyntax');
    }
    return transaction(() => route(request.method, url.pathname, url, body));
  }

  return { handle, access, list };
}

export function scimErrorBody(error) {
  return { schemas: [errorSchema], status: String(error.status), ...(error.scimType ? { scimType: error.scimType } : {}), detail: error.message };
}
