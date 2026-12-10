# A threat hunt is a hypothesis with a query attached, and most hunts are queries looking for a reason to exist

Month four of a DNS hunt that had returned null three times running. Then it fired: a burst of queries to a domain registered nine days earlier, from a fleet of servers that had never touched it. Not an intrusion -- a SaaS migration using a freshly registered vendor domain. That single validated false alarm taught the SOC more about their own network than the previous three months of clean results combined.

The industry confuses hunting with searching: run a curated SPL or KQL snippet against the last thirty days, find nothing, declare the environment clean. That is not a hunt -- it is a spot check. A hunt begins with a hypothesis about adversary behavior in THIS environment ("if credential dumping happened here, we would see X in source Y"), states what the hypothesis predicts before the query runs, and ends by updating the model -- either the environment is cleaner than feared, or the telemetry is thinner than assumed. Both outcomes are wins; both are uninteresting if the query ran first. This collection holds the queries I actually use across KQL, SPL, and Elastic's ES|QL, organized by the ATT&CK hypothesis they test, with the honest context that decides whether a result is signal.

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

The format has an organizational side effect worth naming: a hunt with stated preconditions audits telemetry coverage as it runs, and repeated hunts turn the precondition checks into a continuous coverage monitor. Teams that hunt this way discover their broken agents within weeks of breakage, because a null result from a supposedly-covered source is itself a finding.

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

The WMI row deserves its reputation: event classes 19-21 have almost no legitimate population in most estates, so a hunt there is nearly pure signal -- and the same near-zero-noise event classes are the cheapest possible basis for a permanent detection, which raises the standing question every hunt owes itself: if this hypothesis pays, why is it not a rule yet? A hunt that fires twice becomes a detection or it becomes waste. Hunting is how you learn WHICH detections to build with engineering effort, and running hunts permanently instead of promoting winners is paying lab costs forever for results you could manufacture at home.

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

Hunts run on a calendar for coverage hygiene (monthly rotation of hypotheses), but the valuable ones graduate. The graduation criteria I use: the hypothesis fired on real signal at least once, the noise floor is measured and stable, and the query cost fits scheduled execution. Then it becomes a detection with an owner and leaves the hunt backlog. What stays behind are the high-cost, high-context hunts -- the ones requiring an analyst's judgment about business context -- and those are exactly the ones that should never be automated, because automating them produces either noise or blindness. The discipline closes the loop the whole practice depends on: hypotheses generate hunts, hunts generate baselines and detections, detections free the analysts to generate better hypotheses.

A hunt that starts with a query ends with a shrug -- start with a prediction about your own telemetry, and every run either finds an adversary or finds a hole in your visibility, and both are worth the hour.

The standing rule I hand teams leaving their first hunting workshop: write the prediction before the query, run the precondition before the prediction, and record the baseline after the null -- miss any of the three and you did not hunt, you browsed.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
