# Splunk Security Use Cases

Production-grade Splunk use cases, written for environments that must survive both SOC shifts and real attacks. Each one includes the boring parts that decide whether a use case works: onboarding requirements, cadence rationale, notable event fields, and a runbook stub, because a use case without a runbook is just an alert generator with a documentation page.

## Use case structure

Every use case carries seven parts: objective, data onboarding requirements, the search, scheduled cadence, notable event fields, risk contribution, and the SOC runbook stub. The onboarding requirements are the part everyone skips and the part that fails first: a use case that assumes fields nobody extracts produces zero alerts and zero errors, which is the most dangerous failure mode in detection engineering. The runbook stub states what the analyst should check first, what closes the notable as benign, and what escalates, written in the language of the triage queue rather than the language of the search.

## Risk-based alerting patterns

The risk index design covers what earns points, what decays, and what caps, with the point values treated as hypotheses to be tuned rather than constants to be inherited. Threshold design matches your endpoint count because the same thresholds produce different noise at five hundred versus fifty thousand endpoints, and the entries state their assumptions explicitly so they can be adjusted honestly. Accumulation rules catch slow multi-signal attacks without drowning fast ones, which is the actual design tension in risk-based alerting: the slow attack is the one RBA exists to catch, and it is the one most deployments still miss because the decay windows were copied from a reference architecture.

## Included use cases

Kerberos service ticket anomalies detect roasting with legacy-etype exclusions written from real estates where RC4 service accounts are legitimate, because the exclusion list is what makes the rule deployable. Suspicious process lineage runs as separate profiles for servers and workstations, since one rule for both is noise by construction. Authentication failure trends score by source with lockout-aware logic, so spraying against accounts near lockout does not either false-clear or false-page. Data staging before egress pairs archive creation with unusual outbound volume, which remains the most reliable pre-exfiltration signal in most environments. Service account behavior deviation is the highest-value baseline in most estates and the slowest to build, and the entry is honest about that cost.

## Performance notes

Searches use tstats where possible, filter on indexed fields first, and each entry states why it is scheduled at its cadence, because expensive detections silently make SOCs slower and cadence decisions made once are never revisited. The performance notes are not optimization trivia; they are part of the detection's design, since a search that takes twenty minutes at peak cannot run at a cadence that matters. Cost is part of the design, and the entries treat it that way.

## From use case to program

The collection includes the review cadence that keeps use cases alive: quarterly checks that onboarding still holds, that exclusions still match reality, and that every rule's runbook still matches the SOC's actual workflow. Dead or drifted use cases are retired deliberately rather than left to fire into a queue nobody reads, because a retired use case with a documented reason is a program, and an undead one is an alert generator.

## Scope and authorization

Use cases are designed for environments you own or are authorized to support, and the data requirements assume collection governed by your own privacy and retention policies. Tuning values are starting points; your estate's baselines are the authority, and the entries are built to be tuned rather than trusted.