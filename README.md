# Microsoft Defender XDR lab portfolio

**James Banday** · Windows endpoint investigation, KQL hunting, and incident response

I investigated a suspicious process-injection alert on a Windows 11 lab workstation. The device timeline showed that PowerShell targeted Notepad. I used Notepad's network event to choose the IP for the block indicator and later corroborated the destination in Live Response. [Read the case study](case-study.md)

## What I learned

| Assessment area | What I learned in the lab |
|---|---|
| Configure Microsoft Defender XDR | I saved an attack surface reduction (ASR) rule in **Block** mode to stop JavaScript or VBScript from launching downloaded executables. I verified the rule value and group assignment. With an empty target group, endpoint enforcement was still unverified. |
| Manage devices with Defender for Endpoint | I created a Windows device group and onboarded a Windows 11 workstation. I learned to check for both local onboarding success and an **Active** device record in Defender. |
| Manage incidents | I learned to use the device timeline to identify the target process and `DeviceNetworkEvents` to identify its outbound destination. I correlated the device, process ID, and event time before creating the IP indicator. |
| Manage endpoint investigations | I used Live Response to inspect current connections and Action Center to track an investigation package. The request was **Pending** in my last check. I learned to confirm completion before reporting that evidence was collected. |
| Hunt with KQL and create detections | I built a process hunt and verified that the custom detection was enabled on an hourly schedule. PowerShell launching Notepad is a lead. I used the separate injection event to establish what happened and would review normal usage before automating a response. |

## Walk through the investigation

- Follow the investigation from the first alert to a search across other workstations. [Step-by-step proactive threat hunt](#proactive-threat-hunt-for-suspicious-process-injection)
- Follow the evidence from the device timeline to the block decision. The worked example uses fictional host and address values. [Case study](case-study.md)
- Run the two read-only hunts in Defender Advanced Hunting and see what each result can establish. [KQL queries and notes](queries/README.md)

## Microsoft Applied Skills credential

I earned **Microsoft Applied Skills: Defend against cyberthreats with Microsoft Defender XDR** on **November 26, 2026**. I scored **84%**, above the assessment's **68%** passing threshold. [Certificate PDF](credentials/james-banday-defender-xdr.pdf) · [Microsoft Learn credential](https://learn.microsoft.com/en-us/users/jamesbanday-0962/credentials/applied-skill/defend-against-cyberthreats-with-microsoft-defender-xdr)

## Proactive threat hunt for suspicious process injection

I start with a Defender alert on a Windows 11 workstation that is already reporting to Defender for Endpoint. Process injection means one program puts code into another running program. PowerShell is a normal Windows administration tool, and Notepad is a text editor. I investigate what the two programs did together and search for the same behavior on other workstations, including ones that have no alert.

### Spoken answer

> In my Defender XDR lab, an alert showed PowerShell putting code into Notepad on a Windows 11 workstation. I opened the device timeline and identified the Notepad instance involved. Then I checked its network records to find the address it actually contacted. Defender showed another address for where the remote session began, so I checked the field names before choosing the destination for the lab's block indicator. I later saw the same connection in Live Response. In a proactive hunt, I would look across other workstations for the same behavior, check for a legitimate explanation, and confirm that any response action completed before I reported the outcome.

### Step 1. Identify the risk and state my hypothesis

My concern is that someone may have used PowerShell to run code inside Notepad and make a network connection under the text editor's name. I also check for a routine explanation, such as an administrator opening Notepad to view a file. I would expect the suspicious explanation to have separate evidence of injection or unusual network activity associated with that copy of Notepad.

### Step 2. Open the alert and confirm the workstation is reporting

1. In Microsoft Defender, open **Investigation & response → Incidents & alerts → Alerts**. Filter to the incident time and look for **Suspicious process injection observed**. If your portal opens in **Cases**, open the incident case and select the alert.
2. Open the alert and record the incident or case ID, workstation, account shown, and alert time. Select **See in timeline** or open the device page and select **Timeline**.
3. In the device overview, confirm the workstation is the correct Windows 11 device and check its reporting status and last seen time. I use UTC in my notes so another analyst can compare the same time across Defender screens. [Microsoft's device investigation guide](https://learn.microsoft.com/en-us/defender-endpoint/investigate-machines)

### Step 3. Build the workstation timeline

1. Start with 15 minutes on either side of the alert. Open the relevant process-injection event and note the event time, the program that injected code, and the target program. In my lab, Defender showed PowerShell as the injecting program and Notepad as its target.
2. Record the target's process ID (PID). A PID is the temporary number Windows uses for a running program. I use it with the device and time so I can follow the same instance when several copies of Notepad are open.
3. Review the alert's **Process tree** and nearby events. Check what launched PowerShell, which account was associated with it, what command ran, and what followed. I write down the remote-session initiator address separately because that field shows where the session began.

### Step 4. Find the address the process contacted

1. Open **Advanced Hunting** and search `DeviceNetworkEvents`, the table of network activity. Use the workstation, Notepad PID, and a short window around the injection event. If Defender recorded a unique process ID, I use it to match the same instance across records because Windows can reuse a PID.
2. Look for a `ConnectionSuccess` event and record its `RemoteIP`, remote port, and domain or URL when available. `RemoteIP` tells me where the process connected. I would need separate file or application evidence to say what it downloaded or sent.
3. If I need to check whether the connection is still visible and have approved access, I open **Live Response** from the device page and use `connections`. I compare the device, PID, and remote address with the earlier record. In the lab, the same connection appeared in a closing state. [Network event fields](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table) · [Microsoft's Live Response guide](https://learn.microsoft.com/en-us/defender-endpoint/live-response)

<details>
<summary>Optional Defender query for the workstation</summary>

Replace the example device name, process ID, and UTC time with the values from the timeline. Set the hunting time range to include the event.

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

The search shows what the selected Notepad instance tried to contact around the event. I use the action column to tell a successful connection from a failed or blocked attempt. If the results contain more than one process start time, I cross-check the timeline before assigning the connection to the target.

</details>

### Step 5. Look for the same behavior on other workstations

1. **Search by behavior.** Start with the last seven days of available data. Run the process hunt for PowerShell launching Notepad, then the network hunt for outbound connections from those matches. For each relevant workstation, open its timeline and look for separate evidence of injection. A normal launch can match the first search. [Process hunt](queries/powershell-child.kql) · [Process-to-network hunt](queries/process-connections.kql)
2. **Search by destination.** Search across the devices you can investigate for the confirmed destination address, regardless of which program contacted it. Record which devices and programs appear, when the connections occurred, and whether the activity was successful, blocked, or failed.
3. **Check what is normal.** Compare the findings with approved administrative work, known services, and expected activity on similar workstations. If several unrelated programs contact a shared service, verify the domain and its business use before recommending a broad IP block.

<details>
<summary>Optional Defender query for other workstations</summary>

Replace the fictional example address with the destination you verified in Step 4.

```kusto
let destinationIp = "203.0.113.24";
DeviceNetworkEvents
| where Timestamp >= ago(7d)
| where RemoteIP == destinationIp
| summarize Events = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp)
    by DeviceName, InitiatingProcessFileName, ActionType, RemotePort, RemoteUrl
| order by LastSeen desc
```

Each row shows a device and program with the first and last time Defender saw that activity. I open the timeline for a device that has the same unusual pattern. I also check whether a common business service explains connections from other devices.

</details>

### Step 6. Decide what the evidence supports

- **The activity has a documented explanation.** I link the trusted work record or known service to the matching device, account, and time. I record what I checked and why I believe the activity was expected.
- **The evidence supports escalation.** I escalate when the timeline shows injection and the surrounding activity remains unexplained. I include affected devices, accounts, connection details, and a recommendation the incident lead can act on.
- **The evidence is incomplete.** I keep the finding open and list exactly what is missing, such as an offline workstation, limited access to a device group, or absent telemetry for part of the time window.

### Step 7. Take approved action and verify the outcome

I record the evidence in the incident and follow the team's approval process for actions such as collecting an investigation package, isolating a workstation, or blocking a confirmed destination. After submitting an action, I check **Action Center** for its result. For evidence collection, I also verify that the package can be opened and that it contains the expected forensic summary. In my lab, the last recorded package status was **Pending**. [Microsoft's endpoint response actions](https://learn.microsoft.com/en-us/defender-endpoint/respond-machine-alerts)

### Step 8. Document the hunt and improve the detection

I record the scope and time window, the alert and event references, affected devices, my conclusion, and open response actions. Before turning the hunt into a production detection, I would test it against known normal activity and review the alerts it would generate. I would begin with alerts for analyst review and require stronger evidence and the right approvals before automating device or account actions. [Microsoft's custom detection guide](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules)

### Follow-up questions

**What if the search returns zero results?** I check the time zone and search window, then look for a known event from the same workstation. If that event is also missing, I check whether the device was reporting and whether I can see its data. I record any gaps in the hunt summary.

**How would I explain the finding to a manager?** In this illustrative example, Defender reported that PowerShell inserted code into Notepad on one workstation. Notepad then connected to `203.0.113.24`. I matched the timeline and network records to the same running copy of Notepad. I would check whether any other workstations showed the same behavior, then report the evidence we collected and which response actions are still pending.
