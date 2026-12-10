# A Splunk use case without onboarding requirements and a runbook is an alert generator with a documentation page

After years of building correlation searches and risk-based alerting for environments the size of a national telecom, my position is blunt: the search itself is maybe thirty percent of the work, and it is the thirty percent most likely to already exist somewhere. The parts that decide whether detection works are the boring parts -- field extraction verified, cadence justified per use case, notable fields populated, and a runbook written in the triage queue's language. This collection ships all of it, because shipping only the search is how SOCs end up with dashboards nobody reads and notables nobody can action. Every use case here carries five components: onboarding requirements, the search, the cadence rationale, the notable design, and the retirement note. The fifth one sounds like trivia and is actually the discipline that keeps the other four honest.

## The zero-alert, zero-error failure mode

The most dangerous failure in detection engineering is silent: a use case that assumes fields nobody extracts produces no alerts and no errors, forever. It looks like a quiet environment. It is actually a broken chain between raw logs and the search language. Every use case here begins with explicit onboarding requirements -- sourcetype, expected fields, a sample event captured at delivery:

```text
USE CASE UC-007: Suspicious scheduled task creation (T1053.005)
  SOURCETYPE:  WinEventLog:Security
  REQUIRED:    EventCode=4698, Task_Name, Creator, Command line via
```
```
       Splunk Add-on for Microsoft Windows (event field mapping)
```
```
  SAMPLE:      capture one real 4698 at delivery; if Task_Name is
```
```
       empty, extraction is broken -- do NOT go live
```
```
  DEPENDS:     lookup=asset_criticality.csv (host -> tier)
```

The sample-event line is the cheapest control in this entire collection: a fifteen-minute field check on delivery day. The organizational consequence: zero-alert failures are never discovered by the detection team, because nothing draws attention to something that never fires. They are discovered by an exercise or an incident, both of which are expensive places to learn your data pipeline was broken.

## The search, and what each line is actually for

The correlation search itself should be readable by the analyst who inherits it:

```spl
index=wineventlog EventCode=4698
| lookup asset_criticality host OUTPUT tier
| where tier IN ("tier0","tier1")
| stats count values(Task_Name) as tasks values(Command) as cmds
```
```
by host, Creator, _time
```
```
| where count >= 1
| eval reason=case(match(cmds, "(?i)(powershell|cmd\.exe|mshta|rundll32)"),
```
```
  "script-host in task command", true(), "task on tiered host")
```
```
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

## Cadence is a security decision, and notables are contracts

Scheduled search cadence gets treated as a cost optimization. It is not -- it is a statement about how long you are willing to let an attack run undetected. A correlation search running hourly gives an adversary up to sixty minutes of post-indicator freedom; fifteen-minute cadence quarters that, at real license and compute cost, which is why cadence rationale is documented per use case rather than defaulted. Credential-dumping behaviors deserve the tightest loop you can afford; slow-burn persistence checks tolerate longer windows. And every notable event definition here specifies the fields the triaging analyst will see and the first three things they should check -- a contract with a measurable cost when broken: a notable that opens without the fields needed to triage sends the analyst hunting through raw data, triples handling time, and trains the team that notables are expensive. The runbook stub states what closes the notable as benign and what escalates, in the queue's language rather than SPL. The use-case table that carries the analysis:

| Use case | Cadence | Notable fields required | Benign-close condition | Real noise source |
|---|---|---|---|---|
| UC-007 task on tiered host | 15 min | host, Creator, Task_Name, command | change ticket or known deployment account | SCCM task pushes |
| UC-011 LSASS access | 5 min | host, SourceImage, GrantedAccess | documented backup/AV agent | agent upgrades |
| UC-019 kerberoast volume | 15 min | source host, SPN list, count | known admin tooling window | legacy RC4 accounts |
| UC-023 risk threshold breach | 30 min | user, contributors, scores | correlated HR/system records | single noisy contributor |

The knock-on effect of the contract discipline is throughput: SOC capacity is not headcount, it is headcount multiplied by triage speed, and notable design is where triage speed is actually decided.

## Use cases retire too

The least glamorous section is the retirement note: the conditions under which a use case should be turned off. Data sources get decommissioned, telemetry schemas change, techniques fall out of relevance for an environment. A use case running against dead data is noise in the audit and false confidence in the review. Retirement also has a licensing dimension nobody budgets for: search concurrency and scheduled-search slots are finite Splunk resources, and every zombie use case occupies capacity a live one needs. The tell in most environments is a healthy use case being throttled or staggered into useless cadence while dead ones run on schedule without complaint. A use case that retires cleanly after doing its job is a success story, and treating it as one is what keeps the portfolio honest enough to prune again next quarter.

Risk-based alerting is not about the points. It is about stating your assumptions about signal in writing, sizing them to your environment, and revisiting them before an adversary does it for you.

The uncomfortable summary of two decades of correlation-search work: the searches were never the hard part, and neither is Splunk -- what is hard is keeping the contract between the data, the detection, and the analyst intact long after the go-live meeting, and that is exactly what the onboarding requirements, cadence rationales, notable contracts, and retirement notes in this collection exist to hold.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
