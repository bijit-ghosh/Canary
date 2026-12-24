# Verify audit evidence offline

Export the journal from the dashboard or call `GET /api/evidence` with an operator, verifier, or auditor key. Save the export as a format 1 JSON file. The verifier runs locally on Node.js 24 or later and requires no Canary credentials or network access.

```sh
npm run verify:evidence -- canary-evidence.json
```

The command checks that entries start at sequence 1, remain consecutive, link to the previous hash, and match their own SHA-256 hash. A successful unanchored run reports `trustedThrough: null` and provides a candidate checkpoint for a nonempty export.

## Establish and use a trusted checkpoint

1. Obtain a known-good export from the intended Canary instance through your trusted audit process. Create an initial checkpoint and preserve it in an independently controlled location.
2. Verify each subsequent export against that checkpoint. A changed prefix, a missing record within the chain, or an export ending before the checkpoint fails verification.
3. Save a candidate for the newer checkpoint to a distinct file. Record its workspace or deployment context externally and promote it only after your audit process accepts the new entries.

```sh
npm run verify:evidence -- initial-export.json --write-checkpoint checkpoint-001.json
npm run verify:evidence -- later-export.json --checkpoint checkpoint-001.json --write-checkpoint checkpoint-002.json
```

`trustedThrough` identifies the last sequence covered by the supplied external checkpoint. Entries after that sequence are checked for chain consistency, and require a newer independently trusted checkpoint to establish the full expected history. An unanchored chain can be rebuilt. A valid suffix can also be removed after the last trusted checkpoint. The export verifies journal integrity and sequence. It does not independently attest to the accuracy of the event or validation supplied by an integration.

`GET /api/evidence/checkpoint` (operator, verifier or auditor) returns the latest `format`, `seq` and `hash`, plus an informational `journal_at` timestamp. The verifier accepts that response unchanged as a checkpoint file. Any other extra field is refused.

The CLI exits with status 0 on success and 1 on invalid input, verification failures, or file errors. It never overwrites an existing checkpoint file. Audit teams can also import `verifyEvidence` (a parsed export) or `verifyEvidenceStream` (a byte stream of any size) from `canary-assurance/evidence` in the internal Node package.

## Large journals

Canary sends the export in pages of 200 entries and answers other requests between pages, so exporting a large journal does not hold up admissions. The export covers the journal up to the entry that was last when the request arrived. Entries recorded during the download appear in the next export. The format is unchanged.

The transfer is chunked, without a `Content-Length`. If storage fails or Canary stops part way, the connection is cut, HTTP clients report an error, and the verifier refuses the partial file as incomplete. Retry the export. A restart waits for requests in flight only up to `CANARY_SHUTDOWN_GRACE_MS`, so allow more time than an export takes, or export outside restarts.

The verifier reads one entry at a time, so an export can be larger than Node.js can hold in one string (about 512 MB). It refuses unexpected or repeated keys around the entries. Save large exports with a client that writes to disk:

```sh
curl --fail --silent --show-error -H "Authorization: Bearer $CANARY_AUDITOR_KEY" -o canary-evidence.json "$CANARY_URL/api/evidence"
```

The dashboard's export button builds the file in browser memory, so use the API for journals of hundreds of megabytes.

## Format 1

For each entry, compute SHA-256 over the UTF-8 JSON serialization of these fields in order: `seq`, `at`, `actor`, `kind`, `data`, `previous_hash`. Preserve `data` as its original JSON string. The first entry uses 64 zeros for the previous hash. Checkpoints store `format`, `seq`, and `hash` and should be filed against the originating Canary instance.
