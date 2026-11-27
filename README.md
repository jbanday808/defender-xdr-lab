# Microsoft Defender XDR lab portfolio

**James Banday**

In a Windows 11 lab, Microsoft Defender flagged PowerShell for putting code inside Notepad. I traced that copy of Notepad through the computer's activity records, found the address it contacted, and used that evidence to create a rule to block the destination.

- [Read the step-by-step threat hunt](#proactive-threat-hunt-for-suspicious-process-injection)
- [See the case study and the evidence behind my decision](case-study.md)
- [Open the KQL searches and usage notes](queries/README.md)

## What I learned

| Skill | What I learned |
|---|---|
| Set up Defender XDR | I set a Windows rule to block scripts from launching downloaded programs. I checked the saved setting and its assigned group. The group had no devices at the time, so enforcement still needed to be checked on a workstation. |
| Manage Windows devices | After adding a Windows 11 workstation, I checked that setup succeeded on the computer and that Defender showed the device as **Active**. |
| Investigate an alert | Defender showed one address for where the remote session began and another for where Notepad connected. I used the computer, program, and time to identify the destination before creating the block rule. |
| Collect and verify evidence | I used Live Response to inspect open connections and submitted a request for investigation files. The request was **Pending** at my last check. I learned to verify completion before reporting that evidence was collected. |
| Search for suspicious activity | I used Defender's search language, KQL, to find PowerShell opening Notepad and verified that my hourly alert rule was enabled. A routine task can also produce that match. I would check the surrounding activity before turning on an automatic response. |

## Microsoft Applied Skills credential

I earned **Microsoft Applied Skills: Defend against cyberthreats with Microsoft Defender XDR** on **November 26, 2026**. I scored **84%**, above the **68%** passing threshold. [Certificate PDF](credentials/james-banday-defender-xdr.pdf) · [Microsoft Learn credential](https://learn.microsoft.com/en-us/users/jamesbanday-0962/credentials/applied-skill/defend-against-cyberthreats-with-microsoft-defender-xdr)

## Proactive threat hunt for suspicious process injection

Process injection is when one program puts code inside another running program. In this case, Defender identified PowerShell, a Windows administration tool, and Notepad, a text editor. The alert gave me a place to start. A proactive hunt takes that evidence and looks for the same behavior on other computers, where an alert may never have appeared.

### Spoken answer

> In my Defender lab, an alert showed PowerShell putting code inside Notepad. I used the Windows computer's activity timeline to identify the exact copy of Notepad involved. Then I checked where it connected before creating a rule to block that destination. I later saw the same connection in Defender's Live Response console. In a real investigation, I would look for the same activity on other computers, check whether approved work explained it, and verify the result of any response action I took.

### Step 1. Decide what I need to find out

I want to know whether someone used a familiar program to hide suspicious activity. I also consider routine work, such as an administrator opening a text file from PowerShell. I look for evidence that code was inserted into Notepad and check what that copy of Notepad did afterward.

### Step 2. Open the alert and check the computer

1. In Defender, open **Investigation & response → Incidents & alerts → Alerts** and look for **Suspicious process injection observed**. If the portal opens in **Cases**, open the incident and select the alert.
2. Record the case ID, computer, account shown, and time. Open **See in timeline** to view the computer's activity. Use UTC in the investigation notes so others can compare the same events.
3. Check the device overview for **Windows 11**, the reporting status, and the last time Defender heard from it. This helps me understand what records I can expect to see. [Microsoft's device investigation guide](https://learn.microsoft.com/en-us/defender-endpoint/investigate-machines)

### Step 3. Reconstruct what ran

1. Start with 15 minutes on either side of the alert. Open the injection event and record the time, the program that inserted the code, and the program that received it.
2. Write down Notepad's process ID (PID), the number Windows gives a running program. I also record the computer and the time the program opened, since Windows can reuse that number.
3. Open the alert's **Process tree** to check what started PowerShell, which account it ran under, and what command ran next. Record the remote-session address as the place where the session began.

### Step 4. Find where Notepad connected

In **Advanced Hunting**, search Defender's network records around the event time. Match the computer and the running copy of Notepad. In a successful connection record, `RemoteIP` is the address Notepad contacted. Record the time and any available domain or web address. I would use separate records to determine whether a file was downloaded or sent. [Microsoft's network event fields](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)

If the device is available and I have approved access, I use the `connections` command in **Live Response** to see what is still visible. I compare the running program and destination with the earlier record. In my lab, I saw the same connection in a closing state. [Microsoft's Live Response guide](https://learn.microsoft.com/en-us/defender-endpoint/live-response)

<details>
<summary>Optional KQL search for one computer</summary>

Replace the example computer name, program number, and UTC time with the values from Defender. Set the search time range to cover the event. The results show when the program connected, the destination, and whether the connection succeeded. If the same program number appears with different start times, I cross-check the timeline before choosing a match.

```kusto
let targetDevice = "demo-w11";
let targetPid = 4100;
let injectionTime = datetime(2026-11-26T14:01:12Z);
DeviceNetworkEvents
| where Timestamp between ((injectionTime - 5m) .. (injectionTime + 5m))
| where DeviceName =~ targetDevice
| where InitiatingProcessFileName =~ "notepad.exe"
| where InitiatingProcessId == targetPid
| project Timestamp, DeviceId, DeviceName, InitiatingProcessId,
          InitiatingProcessCreationTime, ActionType, RemoteIP, RemotePort, RemoteUrl
| order by Timestamp asc
```

</details>

### Step 5. Look for related activity on other computers

1. **Look for the same behavior.** Start with seven days of available records. Search for PowerShell opening Notepad and for connections made by the same copy of Notepad within five minutes. Open each relevant device's timeline and look for a separate record of injection. [PowerShell search](queries/powershell-child.kql) · [Notepad network search](queries/process-connections.kql)
2. **Look for the same destination.** Search for the verified address across the computers you can investigate. Record which programs contacted it, when, and whether their connections succeeded, failed, or were blocked.
3. **Check for a routine explanation.** Compare the results with approved work and known services. If the address serves several applications, find out what the business uses it for before recommending a broad block.

<details>
<summary>Optional KQL search for the destination across computers</summary>

Replace the fictional address with the one you verified. The results group activity by computer, program, and connection outcome, and show when Defender first and last saw it.

```kusto
let destinationIp = "203.0.113.24";
DeviceNetworkEvents
| where Timestamp >= ago(7d)
| where RemoteIP == destinationIp
| summarize Events = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp)
    by DeviceName, InitiatingProcessFileName, ActionType, RemotePort, RemoteUrl
| order by LastSeen desc
```

</details>

### Step 6. Decide what the evidence supports

- **Expected activity.** Link the approved work or known service to the computer, account, and time. Record why it explains what Defender saw.
- **Suspicious activity.** Send the incident lead the injection evidence, affected devices and accounts, connection details, and the response you recommend.
- **Evidence still missing.** Keep the case open and record the gap, such as an offline computer or missing records during the period under review.

### Step 7. Take approved action and confirm it completed

Depending on the findings, I would follow the team's approval process to collect investigation files, isolate an affected computer from the network, or block a confirmed destination. I would check **Action Center** for the final result. For a collection request, I would also open the package and check that the forensic summary is present. The last package status I saw in my lab was **Pending**. [Microsoft's endpoint response actions](https://learn.microsoft.com/en-us/defender-endpoint/respond-machine-alerts)

### Step 8. Write up the results and improve the alert

I record which computers and time period I checked, the evidence I found, my conclusion, and any open actions. Before deploying a new alert rule, I would test it against known routine work and review what it flags. I would start with analyst review and require stronger evidence before automating any action on a computer or account. [Microsoft's custom detection guide](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules)

### Follow-up questions

**What if the search returns nothing?** I check the time window and look for a known event from the same computer. If it is missing, I check whether the computer was reporting and whether I have access to its records. I include any gaps in the handoff.

**How would I brief a manager?** “Defender flagged unusual activity on one Windows computer. I traced it to Notepad and verified the network address it contacted. The next step is to see whether other computers showed the same pattern and confirm which response actions completed.”
