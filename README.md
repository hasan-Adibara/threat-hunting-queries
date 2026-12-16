# A threat hunt is a hypothesis with a query attached, and most hunts are queries looking for a reason to exist

Month four of a DNS hunt that had returned null three times running. Then it fired: a burst of queries to a domain registered nine days earlier, from a fleet of servers that had never touched it. Not an intrusion -- a SaaS migration using a freshly registered vendor domain. That single validated false alarm taught the SOC more about their own network than the previous three months of clean results combined.

The industry confuses hunting with searching: run a curated SPL or KQL snippet against the last thirty days, find nothing, declare the environment clean. That is not a hunt -- it is a spot check. A hunt begins with a hypothesis about adversary behavior in THIS environment ("if credential dumping happened here, we would see X in source Y"), states what the hypothesis predicts before the query runs, and ends by updating the model -- either the environment is cleaner than feared, or the telemetry is thinner than assumed. Both outcomes are wins; both are uninteresting if the query ran first. This collection holds the queries I actually use across KQL, SPL, and Elastic's ES|QL, organized by the ATT&CK hypothesis they test.

## The calibrated-null dividend: a model for what hunting buys

Here is the model that makes the opening story make sense, and it is the argument for the whole practice: call it the calibrated-null dividend. Every hunt that runs honestly returns one of three assets, and only the first is the one people expect. Asset one: signal -- an actual adversary behavior found. Asset two: a calibration -- a measured distribution of what the behavior's benign population looks like in this estate, which is the raw material every future detection threshold needs. Asset three: a verified null -- a documented statement that, given coverage X, behavior Y is absent in window Z. The dividend compounds because asset two appreciates: a baseline recorded this month makes next month's hunt a comparison instead of a search, and twelve baselines make the SOC's anomaly detection provenance-true rather than vendor-defaulted. The opening story is asset two in its purest form: a null that got calibrated. The model also explains why hunts without hypotheses produce so little -- a query-first hunt can only ever return asset one or nothing, because without a stated prediction there is no calibration ("normal for what?") and no valid null ("absent from which coverage?"). The hypothesis format below is not ceremony; it is the mechanism that makes all three assets collectable. And the dividend prices the practice honestly: a hunt backlog of twenty hypotheses, one hour each, run monthly, is twenty analyst-hours a month -- the cost of one missed detection's triage spiral -- buying baselines no product purchase substitutes for.

## The hypothesis format: prediction before query

Every query in this collection carries its hypothesis in a fixed shape: behavior assumed, telemetry predicted, environment precondition stated, and the interpretation rule for a null result. The precondition line is the one that saves the most embarrassment -- a null result from a log source that is not collected proves nothing, and hunting against uncollected data is the most common wasted afternoon in detection work. A worked example in the exact format:

```text
HYPOTHESIS H-041: credential dumping via LSASS access
  behavior:     process requests handle to lsass.exe with 0x1010-class
                access rights, then writes a dump file
  telemetry:    Sysmon EID 10 (ProcessAccess), TargetImage endswith
                '\lsass.exe', GrantedAccess endswith '1010';
                secondary: EID 11 *.dmp file create
  precondition: Sysmon config includes process_access tracking on all
                servers -- verified via agent status report
  null-result:  means "no LSASS access events in window"; valid only
                if precondition check returned coverage > 95%
```

The format has an organizational side effect worth naming: a hunt with stated preconditions audits telemetry coverage as it runs, and repeated hunts turn the precondition checks into a continuous coverage monitor -- a null from a supposedly-covered source is itself a finding.

## The same hypothesis in three languages, with honest differences

Writing each hunt natively matters, because each language exposes different fields and forces different assumptions. The LSASS hypothesis in KQL and SPL:

```kusto
// Microsoft 365 Defender / Sentinel (KQL)
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("lsass.exe") and ActionType == "OpenProcess"
| where RequestedAccess endswith "1010" or InitiatingProcessFileName !in~ ("csrss.exe","winlogon.exe","svchost.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName,
  InitiatingProcessCommandLine, AccountName
```

```spl
-- Splunk (Sysmon data model)
index=sysmon EventID=10 TargetImage="*\\lsass.exe"
| where match(GrantedAccess, "1010$")
| stats count values(GrantedAccess) as accesses by SourceImage, Computer
| where SourceImage NOT IN ("csrss.exe", "winlogon.exe", "svchost.exe")
```

The differences are not cosmetic. In the Splunk version, `GrantedAccess` exists only if field extraction is correct -- a parsing defect returns zero rows with no error, so the hunt's first move in SPL estates is `| head 3` on the raw sourcetype to confirm the field exists. In KQL, `ActionType` semantics differ per table and version, and a wrong value silently empties the result. Elastic's ES|QL makes the pipeline explicit -- `FROM logs-* | WHERE event.code == "10" AND ...` -- and its emphasis on `KEEP`/`STATS` chaining makes field-presence failures visible earlier. The discipline: run the query's own precondition check first in every language, every time.

## Hunts ranked by yield, and the noise that decides them

Not all hypotheses pay equally, and the yield ranking is environment-specific. The table below is the triage I apply when prioritizing a hunt backlog, based on which hypotheses have historically paid in telecom-scale estates:

| Hypothesis (ATT&CK) | Primary data source | Typical yield | Dominant noise | Cost to run |
|---|---|---|---|---|
| Kerberoast volume (T1558.003) | Security 4769 | high | legacy RC4 service accounts | low |
| Suspicious child-of-Office (T1059) | 4688 w/ CommandLine | high | document workflows in prod groups | low |
| Task created outside change window (T1053.005) | 4698 + change records | medium-high | SCCM task deployments | medium |
| DNS to young domains from servers (T1071) | DNS resolver logs | medium | SaaS with dynamic infra | medium |
| WMI subscription creation (T1546.003) | Sysmon 19/20/21 | high | near zero legit -- rare event class | low |
| Share-enumeration bursts (T1135) | 5145 share access | low | admin tooling, vulnerability scans | high |

The WMI row deserves its reputation: event classes 19-21 have almost no legitimate population in most estates, so a hunt there is nearly pure signal -- and the same near-zero-noise event classes are the cheapest possible basis for a permanent detection, which raises the standing question every hunt owes itself: if this hypothesis pays, why is it not a rule yet? A hunt that fires twice becomes a detection or it becomes waste. Hunting is how you learn WHICH detections to build with engineering effort, and running hunts permanently instead of promoting winners is paying lab costs forever.

## Where decisions happen: forks that decide what the hunt returns

Fork one, choosing the window: thirty days, or seven? The tempting option is the long window -- more data, more chance of catching something. Wrong turn, twice: the long window multiplies query cost quadratically in some backends (stats over 30 days of 5145-class events on a large estate is a real infrastructure bill), and it buries the behavioral signal the hunt exists for, because a baseline computed over a month of mixed regimes is a number that describes nothing. The right window is the one that matches the hypothesis's cadence -- persistence-class behaviors need weeks; execution-class behaviors are visible in days; and the first run of any new hypothesis should be short precisely so the query's own cost and correctness get validated cheaply. Fork two, the result fork: the hunt returns ten thousand rows. The tempting option is to add filters until the number gets manageable. Wrong turn -- filtering toward a small result is how hunts become searches: the filters encode assumptions nobody tested, and the calibrated-null dividend dies because the population was never characterized. The right move is to flip the hunt into aggregation first: `stats count by` the dimensions the hypothesis cares about, and let the distribution -- not the rows -- be the output. A distribution of 10,000 events across 40 sources is instantly interpretable; 10,000 rows are not. Fork three, the finding fork: the hunt finds something that looks hostile. The tempting option is to escalate immediately as an incident. Wrong turn: the hunt's own records are what let you triage -- the baseline says whether this source has always done this, the precondition says whether the coverage claim holds. The professional sequence is: check the baseline, check the precondition, then decide -- and most first finds, like the opening story, turn out to be the estate teaching you its own normal.

## The null result is a product too

A hunt that finds nothing still produced three assets: a verified precondition (coverage statement), a documented interpretation rule, and a repeatable query with a baseline. The baseline is the part that compounds -- running the same share-access burst query monthly turns "count per source" from an investigation into an anomaly detector with a known distribution, and the month where a single host's count triples is the hunt paying for the whole year. The baseline query itself stays in the repo next to the hypothesis, because a distribution nobody recorded is a distribution nobody can compare against:

```kusto
// monthly baseline: source hosts enumerating admin shares (5145)
SecurityEvent
| where EventID == 5145 and RelativeTargetName startswith "\\admin$"
| summarize share_access=count() by SubjectUserName, IpAddress, bin(TimeGenerated, 1d)
| summarize p50=percentile(share_access, 50), p95=percentile(share_access, 95),
  max=max(share_access) by SubjectUserName
```

Store the output. Next month, the hunt is no longer "did anything bad happen" -- it is "which source deviates from its own recorded p95," which is a question with a numeric answer instead of a feeling. That shift, repeated across a dozen hypotheses, is what turns a hunt backlog into an anomaly-detection program with provenance: every threshold in it traces back to a measured distribution rather than a vendor default.

## What the DNS hunt actually paid

And the hunt from the opening? Its product was not an adversary. It was the discovery that the vendor's new domain pattern belonged on the proxy category allowlist -- tuning input no vendor would have shipped. Hunting's product is not findings; it is calibrated knowledge of what normal looks like, which is the thing every real detection depends on.

## Cadence and the hunt-to-detection pipeline

Hunts run on a calendar for coverage hygiene (monthly rotation of hypotheses), but the valuable ones graduate. The graduation criteria: the hypothesis fired on real signal at least once, the noise floor is measured and stable, and query cost fits scheduled execution. Then it becomes a detection with an owner and leaves the backlog. What stays behind are the high-cost, high-context hunts -- the ones requiring an analyst's judgment about business context -- and those are exactly the ones that should never be automated. The discipline closes the loop the whole practice depends on: hypotheses generate hunts, hunts generate baselines and detections, detections free the analysts to generate better hypotheses.

## Failure modes: how hunts mislead the teams running them

Every stage of the hunt has a lying mode, and each wrong interpretation costs a different thing. The null result that means nothing: run against a source whose precondition was never checked -- the wrong recovery is recording "environment clean for hypothesis X" (the most damaging artifact a hunt can produce, because it carries false authority), and the right one is the precondition gate refusing to record a null without a coverage number. The query returns zero rows on a source that demonstrably has events: field extraction died -- the right one is the raw-sourcetype `| head 3` check that every SPL hunt runs first. The hunt finds a real anomaly and the team chases it for two days: that is not waste -- but the wrong recovery is continuing past the point where the finding has a name; the right one is time-boxing the investigation and writing the disposition either way. The baseline drifts and never gets re-recorded: a p95 measured during a migration is a fiction by the next quarter -- the right recovery is re-recording the baseline when the estate changes, with the change noted next to the numbers. And the program-level failure: the backlog never graduates anything to detections, so the same twenty hypotheses run forever. That is the lab-cost trap from the yield table -- the right recovery is the graduation criteria doing their job: a hypothesis that keeps paying is a rule that should exist, and a hunting program that never builds a rule is a very expensive way to keep re-learning the same distribution. Every failure here shares one root: the hunt was treated as a query when it was actually an experiment, and experiments only produce knowledge when their conditions, predictions, and baselines are recorded before the result arrives.

The standing rule I hand teams leaving their first hunting workshop: write the prediction before the query, run the precondition before the prediction, and record the baseline after the null -- miss any of the three and you browsed.

## The honest counterargument

Objection one: "EDR ships anomaly detection -- hunting is redundant." The vendor model is trained on every estate except yours; its baselines are population priors, not measurements, and the behaviors that matter locally are exactly the ones priors smooth over. Hunting writes the estate's own priors, and the EDR is better with them. Objection two: "No staff -- twenty analyst-hours a month is a fantasy." The hours compete with triage, and triage on an uncalibrated estate costs more: a Kerberoasting alert with no baseline costs a day of "is 400 TGS requests normal?"; with a recorded p95 it costs ten minutes. The backlog is prepaid triage. Objection three, from the engineers: "Hypotheses rot -- ATT&CK coverage shifts, formats drift." Some do: the backlog is reviewed quarterly, dead hypotheses archived with their baselines, and the archived baseline still documents what the estate looked like when the technique mattered. What rot cannot touch is the precondition gate -- telemetry coverage auditing pays regardless of which hypothesis rides on it.

## One complete pass

One hunt run end to end, the honest version. Minute zero: hypothesis H-047, Kerberoast volume, prediction written before any query -- "under 50 TGS-RC4 requests per hour from admin workstations; a 10x spike from one principal is the technique." Minute five: the precondition gate -- 4769 collection verified on all DCs, RC4 still enabled (documented legacy), coverage 98 percent. Minute ten: aggregation pass over seven days, `stats by` principal and hour. Minute fifteen: the distribution lands -- p50 of 3, p95 of 41, one outlier: a backup service account pulling 6,000 TGS requests nightly -- a 2019-built job no security review ever saw. Minute forty: the account is legitimate, but its 2019-era SPN set includes three accounts with domain-admin membership that no longer need it -- the hunt found no adversary and two standing misconfigurations in one hour. Minute fifty: baseline recorded, disposition written, SPN cleanup filed. The hunt's product: a verified null, a calibration, and a finding the scanner tier never surfaces -- and the next Kerberoasting alert in that estate is triaged against a number instead of a shrug.

## Who does this, at what level

What each tier looks like through hunt telemetry.

| Actor tier | What the hunt sees | Population shape | What closes the gap |
|---|---|---|---|
| opportunistic scanner | loud, short bursts on commodity TTPs | spiky outliers against thin baselines | promoted detections from prior hunts |
| organized intrusion actor | low-and-slow behavior matching benign rhythm | tail drift, not spikes | baselines with percentile bands |
| red-team / pentest traffic | TTP-accurate bursts the estate attributes | known-window anomalies | hunting calendar synced to test schedule |
| benign-but-weird operations | the false-alarm population (migrations, backup jobs) | stable clusters with owners | the calibration asset itself |

The organized tier does not fight the thresholds -- it lives under them, which is why percentile-band baselines beat alert counts. The red-team row is the one teams forget to wire: hunts that run during purple-team windows produce free calibrations; hunts that run blind during a pentest produce incident tickets with a shrug.

## A detection that would work

The graduation path deserves its own rule; most hunt programs never operationalize it. Condition: a hypothesis that has fired on validated signal at least once AND has a measured noise floor with p95 under the threshold AND query cost that fits scheduled execution. On graduation: the query ships as a scheduled detection with a named owner, the percentiles become threshold inputs, and the hypothesis leaves the backlog. Threshold tuning uses the recorded distribution, not instinct -- p95 plus headroom for the alert floor, p99 for the page floor. Pairs with the precondition gate inverted: once graduated, the detection monitors its own source coverage, and a drop below 95 percent degrades the alert rather than silently blinding it. Known false positives post-graduation: the benign cluster that shaped the calibration (the backup job, the SCCM service) -- allowlist it in the detection with an owner, because an unowned allowlist entry is drift waiting to happen. And the rule carries an expiry: detections whose technique loses relevance get retired on review, because a detection library nobody prunes becomes its own noise floor.

## Hunt leads

Where hunting goes next, in yield order. First: identity-provider telemetry -- token issuance anomalies, impossible-travel within the IdP logs, and service-principal credential additions; on-prem baselines are maturing while cloud-identity baselines barely exist. Second: agentic AI workload telemetry -- service identities invoked by automation, LLM API keys from server subnets, and what normal looks like for a workload that reasons; only the calibration asset will price it. Third: hunts against the backup and recovery plane -- backup tooling credentials are the tier every intrusion actor wants. Fourth: cross-language hunts in one hypothesis repo -- the same prediction in KQL, SPL, and ES|QL with per-language precondition gates. Fifth: baselining the hunts themselves -- hypothesis age, graduation rate, null-with-coverage ratio -- because a backlog without baselines is just an inventory. The techniques keep mutating; the calibration discipline does not.

## Proof of concept

`v5-poc/threat-hunting-queries-poc.py` enforces the discipline mechanically: feed it backlog entries and it validates the hypothesis format (prediction before query, named source schema, stated threshold), lints the query for leading wildcards and schema mismatches, and computes the noise floor from your benign-rate calibration sample so a proposed threshold is judged against p95 instead of instinct:

```python
def validate(entry):
    checks = []
    if entry["prediction"] and entry["prediction"].startswith("if "):
        checks.append(("[PASS]", "prediction stated before query"))
    else:
        checks.append(("[FAIL]", "no falsifiable prediction -- this is a search"))
    if entry["threshold"] is None:
        checks.append(("[FAIL]", "threshold missing -> cannot calibrate"))
    p50, p95, p99 = noise_floor(entry["id"])
    return checks
```

On the two embedded fixtures it rejects one query-shaped entry and passes one calibrated hunt whose threshold sits above the measured p95.

## The lab

`v5-lab/threat-hunting-queries-lab.yml` runs the drill offline: swap in your own backlog entries and benign-rate samples. An optional single-node Elasticsearch plus Kibana stack lets you collect your first real calibration using the sample data loader.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

## Harder problems

### What stops working at scale
A library of KQL/SPL queries is inventory; the senior surface is *hypothesis portfolio management* — knowing which hunts the estate's telemetry can actually support, ranked by prior adversary value, and retired honestly when a hypothesis exhausts its yield. At scale the deliverable is not queries; it is the decision record: what was hunted, on what data, with what result, and what that null result is worth.

### The advanced variant
Two disciplines past query-writing: calibration (establishing the false-positive baseline before the hunt so a "hit" means something — the calibrated-null dividend) and telemetry-gap hunting — running a hypothesis you know the estate cannot currently support, documenting exactly which log source is missing, and converting the null into a capability requirement with a named owner. The advanced hunter's most valuable artifact is often the hunt that proved a gap, not the one that found a threat.

### The neighboring repos
The signature-layer complement is `sigma-detection-rules`; the TTP provenance for hypotheses is `mitre-attack-mapping-lab`; the gap-to-requirement conversion pairs with `vulnerability-management-playbook`'s prioritization math.
