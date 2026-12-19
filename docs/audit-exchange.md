# External audit anchors and evidence indexes

Canary can send a compact journal checkpoint to an enterprise-provisioned write-once archive and retrieve it for independent comparison. It can also create an illustrative evidence index for selected EU AI Act provisions, ISO/IEC 42001 clauses, or SOC 2 common criteria.

## Archive a checkpoint

Use an approved HTTPS archive endpoint or gateway governed separately from the Canary instance. Provision retention-locked storage, restrict its retention and deletion privileges, and test the endpoint's conditional-create behavior as part of onboarding. Keep control of the writer, reader, and archive administrator roles separate. The archive determines retention and immutability.

The adapter conditionally creates the terminal checkpoint at:

```text
<base-url>/canary-anchor-v1/<instance-id>/<sequence>.json
```

The request is a `PUT` with `If-None-Match: *` and a JSON body containing the instance identifier, journal sequence, and terminal hash. The gateway should return HTTP 200, 201, or 204 after creation and 412 when the object already exists. It must return the exact stored bytes on a corresponding `GET`. Canary reads back the object and checks it against the verified local journal before reporting success. A retry succeeds when the original bytes match. A conflicting checkpoint raises an error. The adapter sends checkpoint metadata only.

```sh
npm run audit:exchange -- anchor canary-evidence.json --instance payments-prod --endpoint https://archive.example/audit
npm run audit:exchange -- check-anchor later-export.json --instance payments-prod --endpoint https://archive.example/audit --sequence 142
```

Set `CANARY_AUDIT_ARCHIVE_TOKEN` from an approved secret source when the gateway requires bearer authentication. The first command uses the terminal sequence in the export. The second verifies the longer export and compares its selected prefix with the retained anchor. Record the expected sequence through your independent audit process. An exact readback provides evidence that the checkpoint is present at the configured endpoint at verification time. Retention assurance comes from the archive’s enforced configuration and independent review.

## Build an evidence index

```sh
npm run audit:exchange -- map canary-evidence.json --framework eu-ai-act --checkpoint checkpoint.json --output eu-evidence-index.json
npm run audit:exchange -- map canary-evidence.json --framework iso-42001
npm run audit:exchange -- map canary-evidence.json --framework soc2
```

The command verifies the input journal and reports the trusted checkpoint coverage when one is supplied. Each matching record is represented by its sequence, timestamp, event type, and hash. The index links evidence without copying the underlying protected record bodies. Empty sections expose where the selected mapping has no matching evidence. Organization-specific reviewers determine applicability, sufficiency, and any records required by their regulatory or assurance process. These mappings illustrate evidence categories and carry no certification or finding of compliance.
