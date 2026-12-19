# Canary 1.3.0 RC 1 · Model assurance preview

Canary adds governed model evidence to the existing runtime controls. This release candidate is for reference deployment and evaluation. The stable release remains 1.2.0.

| Workstream | Included | Remaining |
| --- | --- | --- |
| Model inventory and training data | Versioned deployment profiles record owners, intended use, training data types, sources, approximate quantities, licensing, and fine-tuning disclosures. | Live disclosure intake and verification for a named provider. |
| Client data restrictions | Record training, fine-tuning, evaluation and retention terms. Unknown or conflicting terms block protected deployments where policy prohibits those uses. | Compare live contractual and provider settings and define retention periods. |
| Decision trace | Authorized readers can retrieve the gate, execution claim, profile revision, registered prompt version, and reported outcome for an event. Decision explanations also expose linked approval and runtime records. | Originating user request, retrieved inputs, verified runtime prompt version, and delegated-agent lineage. |
| Behavior and interpretability | Time-limited evidence reviews bind to the current profile and can block execution and promotion. The separate research plane records reviewed interpretability experiments without affecting admission. | Automated model evaluations and live interpretability studies. Private reasoning is outside scope. |
| Enterprise enforcement | Existing gateway, review queue, alerting, and emergency hold remain packaged. | Qualify exclusive enterprise tool access, reviewer routing, recovery, and production capacity. |
| Audit evidence | Profiles and reviews are journaled for the existing evidence export and checkpoint workflow. | Qualify independent retention and a redacted enterprise evidence pack. |

[Configuration and verification guide](../../docs/model-assurance.md) · [HTML project status](../../docs/status/index.html)
