import { createHash } from 'node:crypto';

export const genesisHash = '0'.repeat(64);
const hashPattern = /^[0-9a-f]{64}$/;

export function journalHash({ seq, at, actor, kind, data, previous_hash }) {
  const serialized = JSON.stringify({ seq, at, actor, kind, data, previous_hash });
  return createHash('sha256').update(serialized).digest('hex');
}

function hasFields(record, fields) {
  return record && typeof record === 'object' && !Array.isArray(record) &&
    Object.keys(record).length === fields.length && fields.every(field => Object.hasOwn(record, field));
}

export function verifyEvidence(evidence, checkpoint) {
  if (!hasFields(evidence, ['format', 'entries']) || evidence.format !== 1 || !Array.isArray(evidence.entries)) {
    throw new Error('Expected a format 1 Canary evidence export.');
  }
  const anchored = checkpoint !== undefined;
  // GET /api/evidence/checkpoint adds an informational journal_at timestamp; any other extra field is refused.
  const stamped = checkpoint && typeof checkpoint === 'object' && Object.hasOwn(checkpoint, 'journal_at');
  if (anchored && (!hasFields(checkpoint, stamped ? ['format', 'seq', 'hash', 'journal_at'] : ['format', 'seq', 'hash']) ||
      (stamped && (typeof checkpoint.journal_at !== 'string' || Number.isNaN(Date.parse(checkpoint.journal_at)))) ||
      checkpoint.format !== 1 ||
      !Number.isSafeInteger(checkpoint.seq) || checkpoint.seq < 1 ||
      typeof checkpoint.hash !== 'string' || !hashPattern.test(checkpoint.hash))) {
    throw new Error('Expected a format 1 checkpoint with a positive sequence and a SHA-256 hash.');
  }
  if (anchored && evidence.entries.length < checkpoint.seq) {
    throw new Error('The export ends before the trusted checkpoint.');
  }

  let previous = genesisHash;
  for (const [index, entry] of evidence.entries.entries()) {
    const seq = index + 1;
    if (!hasFields(entry, ['seq', 'at', 'actor', 'kind', 'data', 'previous_hash', 'hash']) || entry.seq !== seq ||
        !['at', 'actor', 'kind', 'data'].every(field => typeof entry[field] === 'string') ||
        typeof entry.hash !== 'string' || !hashPattern.test(entry.hash)) {
      throw new Error('Invalid entry shape or sequence at entry ' + seq + '.');
    }
    if (entry.previous_hash !== previous) throw new Error('Previous hash mismatch at entry ' + seq + '.');
    if (entry.hash !== journalHash(entry)) throw new Error('Entry hash mismatch at entry ' + seq + '.');
    if (anchored && seq === checkpoint.seq && entry.hash !== checkpoint.hash) {
      throw new Error('Trusted checkpoint mismatch at entry ' + seq + '.');
    }
    previous = entry.hash;
  }

  return { entries: evidence.entries.length, trustedThrough: anchored ? checkpoint.seq : null,
    checkpoint: evidence.entries.length ? { format: 1, seq: evidence.entries.length, hash: previous } : null };
}
