import { createHash } from 'node:crypto';
import { setImmediate as nextTurn } from 'node:timers/promises';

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

const formatError = 'Expected a format 1 Canary evidence export.';

/** Verify a journal one entry at a time: call add() for each entry in order, then finish() for the result. */
export function evidenceVerifier(checkpoint) {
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

  let count = 0;
  let previous = genesisHash;
  return {
    add(entry) {
      const seq = count + 1;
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
      count = seq;
    },
    finish() {
      if (anchored && count < checkpoint.seq) throw new Error('The export ends before the trusted checkpoint.');
      return { entries: count, trustedThrough: anchored ? checkpoint.seq : null,
        checkpoint: count ? { format: 1, seq: count, hash: previous } : null };
    },
  };
}

export function verifyEvidence(evidence, checkpoint) {
  if (!hasFields(evidence, ['format', 'entries']) || evidence.format !== 1 || !Array.isArray(evidence.entries)) {
    throw new Error(formatError);
  }
  const verifier = evidenceVerifier(checkpoint);
  if (checkpoint !== undefined && evidence.entries.length < checkpoint.seq) {
    throw new Error('The export ends before the trusted checkpoint.');
  }
  for (const entry of evidence.entries) verifier.add(entry);
  return verifier.finish();
}

// The text allowed around entries, in either key order. Anything else, such as a second "entries" key that a JSON
// parser would let replace the first, is refused, so a streamed read never accepts what a whole read would not.
const opening = /^[ \t\r\n]*\{[ \t\r\n]*(?:("format"[ \t\r\n]*:[ \t\r\n]*1)[ \t\r\n]*,[ \t\r\n]*)?"entries"[ \t\r\n]*:[ \t\r\n]*\[[ \t\r\n]*$/;
const separator = /^[ \t\r\n]*,[ \t\r\n]*$/;
const closing = /^[ \t\r\n]*\][ \t\r\n]*(?:,[ \t\r\n]*("format"[ \t\r\n]*:[ \t\r\n]*1)[ \t\r\n]*)?\}[ \t\r\n]*$/;

/**
 * Read a format 1 export from an iterable of byte chunks, such as a file stream, and yield its entries. Only one
 * entry is held at a time, so an export may be larger than the longest string or the memory Node.js allows.
 */
export async function* readEvidence(chunks) {
  let outside = '';
  let partial = [];
  let depth = 0;
  let inString = false;
  let escaped = false;
  let count = 0;
  let formatFirst = false;
  for await (const chunk of chunks) {
    const bytes = Buffer.from(chunk);
    let start = 0;
    for (let index = 0; index < bytes.length; index++) {
      const byte = bytes[index];
      if (inString) {
        if (escaped) escaped = false;
        else if (byte === 0x5c) escaped = true; // backslash
        else if (byte === 0x22) inString = false;
      } else if (byte === 0x22) inString = true; // double quote
      else if (byte === 0x7b || byte === 0x5b) { // { or [
        if (depth === 2 && byte === 0x7b) {
          outside += bytes.toString('utf8', start, index);
          const match = (count ? separator : opening).exec(outside);
          if (!match) throw new Error(formatError);
          if (!count) formatFirst = Boolean(match[1]);
          outside = '';
          start = index;
        }
        depth++;
      } else if (byte === 0x7d || byte === 0x5d) { // } or ]
        depth--;
        if (depth === 2 && byte === 0x7d) {
          partial.push(bytes.subarray(start, index + 1));
          start = index + 1;
          count++;
          let entry;
          try { entry = JSON.parse(Buffer.concat(partial).toString()); }
          catch { throw new Error('Invalid JSON at entry ' + count + '.'); }
          partial = [];
          yield entry;
        }
      }
    }
    if (depth > 2) partial.push(bytes.subarray(start));
    else outside += bytes.toString('utf8', start);
  }
  if (depth !== 0 || inString) throw new Error('The export is incomplete.');
  if (count) {
    const match = closing.exec(outside);
    if (!match || Boolean(match[1]) === formatFirst) throw new Error(formatError);
    return;
  }
  let empty;
  try { empty = JSON.parse(outside); } catch { throw new Error(formatError); }
  if (!hasFields(empty, ['format', 'entries']) || empty.format !== 1 || !Array.isArray(empty.entries) || empty.entries.length) {
    throw new Error(formatError);
  }
}

/** Verify a format 1 export of any size from an iterable of byte chunks, with the checks verifyEvidence makes. */
export async function verifyEvidenceStream(chunks, checkpoint) {
  const verifier = evidenceVerifier(checkpoint);
  for await (const entry of readEvidence(chunks)) verifier.add(entry);
  return verifier.finish();
}

const exportPageSize = 200;

/**
 * The journal as format 1 JSON text, in pages. The export ends at the last entry recorded when it started: the
 * journal only grows, so the pages form one unbroken chain although entries are added while it is sent. Each page
 * is a short read outside any transaction, and other requests run between pages.
 */
export function exportEvidence(sql) {
  const { first, last } = sql('SELECT (SELECT MIN(seq) FROM journal) AS first, (SELECT MAX(seq) FROM journal) AS last').get();
  return (async function* () {
    yield '{"format":1,"entries":[';
    let after = (first ?? 1) - 1;
    let separate = '';
    while (last !== null && after < last) {
      await nextTurn();
      const page = sql('SELECT * FROM journal WHERE seq > ? AND seq <= ? ORDER BY seq LIMIT ' + exportPageSize).all(after, last);
      if (!page.length) break;
      yield separate + JSON.stringify(page).slice(1, -1);
      separate = ',';
      after = page.at(-1).seq;
    }
    yield ']}';
  })();
}
