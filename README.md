# A Splunk use case without onboarding requirements and a runbook is an alert generator with a documentation page

After years of building correlation searches and risk-based alerting for environments the size of a national telecom, my position is blunt: the search itself is maybe thirty percent of the work, and it is the thirty percent most likely to already exist somewhere. The parts that decide whether detection works are the boring parts -- field extraction verified, cadence justified per use case, notable fields populated, and a runbook written in the triage queue's language. This collection ships all of it, because shipping only the search is how SOCs end up with dashboards nobody reads and notables nobody can action. Every use case here carries five components: onboarding requirements, the search, the cadence rationale, the notable design, and the retirement note. The fifth one sounds like trivia and is actually the discipline that keeps the other four honest.

## The triage tax: a model for sizing the whole portfolio

Here is the model that governs every design decision below: call it the triage tax. Every use case deployed into a SOC levies a recurring cost on analyst attention, and the cost is not the license or the CPU -- it is the minutes per notable times the notables per day. A use case firing 20 times a day at 6 minutes of triage per notable consumes two analyst-hours daily, every day, whether or not anything real ever fires -- and that consumption is paid out of the same fixed budget that real incidents compete for. Run the arithmetic on a realistic SOC: eight analysts, three shifts, an effective triage capacity of perhaps 100 notables a day for the whole team. A portfolio of 40 use cases averaging 3 notables a day each consumes exactly that entire capacity, leaving zero headroom for anything a real incident generates. This is why detection portfolios fail not at the sophisticated use cases but arithmetically: nobody sums the tax until the SOC is drowning, and by then the drowning looks like a staffing problem rather than a portfolio problem. The model yields three design rules. First, expected tax is a deployment gate: a use case whose projected daily notables exceed what its value justifies does not ship, at any severity. Second, triage speed is a design target: notable fields, runbook stubs, and pre-computed reasons exist to cut the per-notable minutes, and cutting 6 minutes to 2 across 100 notables a day buys back an analyst. Third, the tax is paid on false positives and true positives alike, which is why the retirement note matters as much as the search -- a zombie use case taxes the SOC for nothing indefinitely. Every section below is the triage tax being managed in one specific place.

## The zero-alert, zero-error failure mode

The most dangerous failure in detection engineering is silent: a use case that assumes fields nobody extracts produces no alerts and no errors, forever. It looks like a quiet environment. It is actually a broken chain between raw logs and the search language. Every use case here begins with explicit onboarding requirements -- sourcetype, expected fields, a sample event captured at delivery:

```text
USE CASE UC-007: Suspicious scheduled task creation (T1053.005)
  SOURCETYPE:  WinEventLog:Security
  REQUIRED:    EventCode=4698, Task_Name, Creator, Command line via
               Splunk Add-on for Microsoft Windows (event field mapping)
  SAMPLE:      capture one real 4698 at delivery; if Task_Name is
               empty, extraction is broken -- do NOT go live
  DEPENDS:     lookup=asset_criticality.csv (host -> tier)
```

The sample-event line is the cheapest control in this entire collection: a fifteen-minute field check on delivery day. The organizational consequence: zero-alert failures are never discovered by the detection team, because nothing draws attention to something that never fires. They are discovered by an exercise or an incident, both of which are expensive places to learn your data pipeline was broken.

## The search, and what each line is actually for

The correlation search itself should be readable by the analyst who inherits it:

```spl
index=wineventlog EventCode=4698
| lookup asset_criticality host OUTPUT tier
| where tier IN ("tier0","tier1")
| stats count values(Task_Name) as tasks values(Command) as cmds by host, Creator, _time
| where count >= 1
| eval reason=case(match(cmds, "(?i)(powershell|cmd\.exe|mshta|rundll32)"),
    "script-host in task command", true(), "task on tiered host")
```

Three design decisions are embedded. The criticality lookup means the alert fires on Tier-0/Tier-1 hosts only at this severity -- scheduled tasks on workstations are a separate lower-priority use case, not a filter buried in this one, because separating them keeps the tuning honest (you can adjust workstation sensitivity without touching server coverage). The `stats ... by Creator` exists because the creator account is the field that turns an alert into a triage story: a task created by the SCCM service account is noise, one created by a user account at 03:00 is a conversation. The `reason` eval pre-computes the analyst's first question. That is notable design, not decoration.

## Risk-based alerting is hypothesis management, not point arithmetic

RBA gets implemented as a numbers ritual: inherit point values from a reference architecture, accumulate, alert at a threshold, done. That inverts the actual work. Every point value in my designs is a hypothesis about how much signal a behavior carries, tuned against the environment until the accumulation behaves:

```spl
index=risk source="UC-007"
| stats sum(risk_score) as total_risk by user, host
| where total_risk > 40
```

The design tension RBA exists to resolve is the slow multi-signal attack: no single event justifies an alert, but the accumulation does -- a user with a suspicious task (10), a new admin group membership (15), an unusual 4624 type 3 source (10), and an off-hours share sweep (10) crosses the threshold without ever firing a standalone alert. The failure mode in most deployments is copied decay windows: a slow attack that spreads its signals across days walks out between decay resets. Decay and thresholds must be derived from your environment, and they must state their assumptions explicitly so they can be adjusted honestly. The sizing rule I use is embarrassingly simple and works: count the contributors, estimate each one's legitimate daily firing population from a week of data, and set the threshold above the p99 of innocent accumulation. That arithmetic is a spreadsheet, not a science, but it produces thresholds you can defend in a review -- and it flags immediately when a contributor's legitimate population is so large that it alone owns the threshold, which is the classic silent RBA killer: one noisy contributor whose daily innocent traffic sits above the alert line, drowning every real accumulation underneath it. The second discipline is watching what actually earns points in production: if specific contributors fire constantly and never accompany real incidents, they are noise wearing a point value, consuming threshold headroom real signal needs. I treat point-value review like rule tuning -- quarterly, evidence-based, willing to zero out contributors that looked right on paper. An RBA deployment that has never demoted a point value has never actually been tuned; it has been configured once and admired since.

## The operator decision path: forks in the use-case lifecycle

Fork one, delivery day: go live when the search runs clean, or when the sample event proves the fields? The tempting option is the clean search -- the query executes, the syntax validates, momentum says ship. Wrong turn: a search that runs clean against missing fields returns zero rows with zero errors, the exact failure mode this collection exists to prevent, and the fifteen-minute sample-event check is the only gate that catches it. The rule is mechanical: no use case goes live without one real captured event showing every required field populated. Fork two, the tuning fork: the use case fires 30 times a day and the noise is one SCCM service account. The tempting option is to filter the account in the search. Wrong turn, subtly: filtering inside the search buries the decision where the next tuning pass will not find it -- the right form is the lookup (a `known_deployment_accounts.csv` the search consults), because a lookup is visible, versionable, and auditable in a way an inline filter never is. Fork three, the portfolio fork that CISOs create: "onboard these 60 use cases this quarter." The tempting option is to import them all and report the number. Wrong turn, by the triage tax arithmetic: 60 use cases at even 2 notables a day each is 120 notables daily -- more than the team's entire capacity -- and the portfolio will be tuned by whoever gets exhausted first, which is the analysts, silently, one suppression at a time. The right sequence is a paced rollout: five use cases, each with the full five components, each surviving two weeks of real tax measurement, before the next five. The throughput math caps the program honestly: a team that can fully onboard, tune, and document five use cases a month builds 60 a year -- and a portfolio that size, every entry carrying its contract, outperforms a 300-rule import in every measurement that matters.

## Cadence is a security decision, and notables are contracts

Scheduled search cadence gets treated as a cost optimization. It is not -- it is a statement about how long you are willing to let an attack run undetected. A correlation search running hourly gives an adversary up to sixty minutes of post-indicator freedom; fifteen-minute cadence quarters that, at real license and compute cost, which is why cadence rationale is documented per use case rather than defaulted. Credential-dumping behaviors deserve the tightest loop you can afford; slow-burn persistence checks tolerate longer windows. And every notable event definition here specifies the fields the triaging analyst will see and the first three things they should check -- a contract with a measurable cost when broken: a notable that opens without the fields needed to triage sends the analyst hunting through raw data, triples handling time, and trains the team that notables are expensive. The runbook stub states what closes the notable as benign and what escalates, in the queue's language rather than SPL. The use-case table that carries the analysis:

| Use case | Cadence | Notable fields required | Benign-close condition | Real noise source |
|---|---|---|---|---|
| UC-007 task on tiered host | 15 min | host, Creator, Task_Name, command | change ticket or known deployment account | SCCM task pushes |
| UC-011 LSASS access | 5 min | host, SourceImage, GrantedAccess | documented backup/AV agent | agent upgrades |
| UC-019 kerberoast volume | 15 min | source host, SPN list, count | known admin tooling window | legacy RC4 accounts |
| UC-023 risk threshold breach | 30 min | user, contributors, scores | correlated HR/system records | single noisy contributor |

The knock-on effect of the contract discipline is throughput: SOC capacity is not headcount, it is headcount multiplied by triage speed, and notable design is where triage speed is actually decided.

## Failure modes: how use cases fail after go-live

Each component has a signature failure, and most of them are silent by nature, which is why the countermeasures are procedural. The zero-alert failure: fields stopped extracting after an add-on upgrade three months ago, and the use case has run 2,000 times producing nothing -- the wrong recovery is none, because nobody noticed; the right one is a scheduled health search per use case (expected daily event volume per source, alerting the detection team when it drops to zero), which converts the silent failure into a paged one. The noisy failure: the use case fires 50 times a day and analysts suppress it informally -- the wrong recovery is pretending the suppressions are tuning; the right one is treating the firing rate as a defect ticket with a deadline, because informal suppression is the portfolio's memory of its own blindness. The contract failure: notables open without their fields, triage takes 20 minutes instead of 6, and the queue quietly backlogs -- the wrong recovery is hiring; the right one is fixing the notable definition, because a staffing request triggered by a field extraction is a misdirected budget line. The dependency failure: `asset_criticality.csv` goes stale after a network redesign, tier assignments are wrong, and the use case alerts on the wrong hosts at the wrong severity -- the wrong recovery is losing trust in the use case and widening it to everything; the right one is giving the lookup an owner and a review date, because every lookup is a configuration with a decay clock. The retirement failure is the quietest: a use case runs against a decommissioned sourcetype for a year, generating nothing, consuming a scheduled-search slot that a live use case needed -- and the tell is a healthy use case throttled into uselessness while dead ones run on time. The standing cure for the whole set is the same instinct: every component of every use case is a living contract with a named owner, and the portfolio gets audited the way any production system does -- not because audits are fun, but because the failure modes here are all invisible until an incident pays for the discovery.

## Use cases retire too

The least glamorous section is the retirement note: the conditions under which a use case should be turned off. Data sources get decommissioned, telemetry schemas change, techniques fall out of relevance for an environment. A use case running against dead data is noise in the audit and false confidence in the review. Retirement also has a licensing dimension nobody budgets for: search concurrency and scheduled-search slots are finite Splunk resources, and every zombie use case occupies capacity a live one needs. The tell in most environments is a healthy use case being throttled or staggered into useless cadence while dead ones run on schedule without complaint. A use case that retires cleanly after doing its job is a success story, and treating it as one is what keeps the portfolio honest enough to prune again next quarter.

## The dialectic: the strongest argument for a big detection portfolio, then the attack

State the defense better than the framework vendors do. A broad, standardized detection portfolio -- MITRE-mapped, risk-scored, deployed across every endpoint and identity log source -- is how a SOC converts headcount into coverage: without breadth,,.

The bypass evolution, which is the triage tax compounding. Generation one: the portfolio is broad and every rule fires liberally; analysts drown, and the defense dies not by being wrong but by being unaffordable. Generation two: the SOC tunes aggressively -- suppressions, thresholds, allowlists -- and the adversary's evolution is to look exactly like the allowlist: living-off-the-land behaviors, admin tooling, service accounts. Generation three: RBA is adopted to smooth the noise, and adversaries respond by keeping each individual signal below threshold -- low-and-slow tradecraft is effectively an attack on the accumulation model itself. Where does the defense genuinely hold? Where the pipeline beneath the rules is healthy: verified field extraction, honest cadence, and the sample-event gate. The defense loses wherever the portfolio is a number rather than a set of contracts.

## End-to-end trace: one notable, from raw event to closed ticket

Follow one artifact: a suspicious scheduled task on a Tier-0 host through the full pipeline.

1. Emission, "host action -> event": a 4698 lands in WinEventLog:Security with Task_Name, Creator, and command; the Windows add-on maps the fields -- the onboarding requirements said which fields had to survive this step.
2. Ingest, "event -> index": the event is indexed into wineventlog with the sourcetype's field extractions intact; a broken add-on here produces the zero-alert failure that no search syntax error would ever reveal.
3. Correlation, "index -> match": the UC-007 search runs on its 15-minute cron,
4. Notable creation, "match -> queue item": the notable opens with host, Creator, Task_Name, command,.
5. Triage, "queue item -> disposition": the analyst checks the runbook's first question (change ticket? known deployment account via lookup?) and resolves in the 12-minute window the design targeted.
6. Closure, "disposition -> record": benign close with reason code, or escalation to incident; either way the disposition feeds the use case's health metrics.
7. Review, "record -> tuning": firing rate, disposition distribution, and reason codes feed the quarterly point-value and threshold review -- closing the loop that keeps the tax priced.

Steps 1-2 are where silent death lives, steps 5-6 are where the tax is actually paid, and step 7 is the only step most programs skip.

## The same weakness, three tiers of "adversary"

A script kiddie triggers UC-007 by running a downloaded PowerShell stager wrapped in schtasks.

An organized intrusion set creates the task with schtasks using the SCCM service account's cloned context during a change window, with a command line that matches the benign deployment pattern -- the use case either does not fire or fires into the allowlist. The defenders' tell is not the rule firing but the lookup drifting: a deployment account appearing on hosts it never touched before.

The advanced actor does not create a scheduled task at all -- they abuse an existing one. Task modification (4698's sibling event 4699/4692 paths), COM object hijacking of an already-running task, or simply waiting for the cadence gap between two cron runs. Nothing in UC-007's telemetry exists to see.

## A detection rule for the detection pipeline itself

The health search I attach to every use case -- the zero-alert detector, in SPL:

```spl
index=wineventlog EventCode=4698 earliest=-24h
| stats count as events_24h
| appendcols [| inputlookup uc_registry.csv | where uc="UC-007"
  | fields expected_daily_min ]
| where events_24h < expected_daily_min
```

The false-positive budget: this fires whenever the estate legitimately stops producing 4698s -- a holiday weekend with no change activity, a domain controller outage, an ingestion lag. The threshold comes from the uc_registry lookup, not from the search, so adjusting sensitivity is an auditable data change.

## What I would hunt next

Three adjacent surfaces. First, the lookup layer: every portfolio I audit has lookups -- asset criticality, deployment accounts, analyst allowlists -- that no one owns, and an attacker who can write to one owns the portfolio's judgment; I would hunt for lookup write access and change history before hunting for anything else. Second, the suppression memory: informal analyst suppressions, dashboard filters, and "we just ignore that one" habits are detection debt that exists in no system of record -- an interview-based audit of what analysts actually close without reading would map the real portfolio, and I expect the delta from the official one to be large. Third, cadence exploitation as a research topic: measuring, per use case, how much attacker freedom the cron schedule grants, then staggering crons adversarially -- the same search at jittered intervals is a materially different defensive posture, and nobody treats scheduling as an attacker-facing decision. The general instinct: treat the detection portfolio itself as an attack surface with its own threat model,




Risk-based alerting is not about the points. It is about stating your assumptions about signal in writing, sizing them to your environment, and revisiting them before an adversary does it for you.

The uncomfortable summary of two decades of correlation-search work: the searches were never the hard part, and neither is Splunk -- what is hard is keeping the contract between the data, the detection, and the analyst intact long after the go-live meeting, and that is exactly what the onboarding requirements, cadence rationales, notable contracts, and retirement notes in this collection exist to hold.

Run the cost arithmetic before adopting any new rule: 5 detections x 20 = 100 scheduled searches per hour against a tier that absorbs about 60 without search-head strain means either staggering the crons or buying headroom -- and asking which notable events an analyst can actually close in a 12-minute triage window.

Capacity is arithmetic, not opinion: 5 detections x 20 runs = 100 scheduled searches hourly, and 100 - 60 = 40 searches of excess load is either a cron-staggering task or a hardware request.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
