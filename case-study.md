# Which IP did the process contact?

I investigated a Defender alert for suspicious process injection on an onboarded Windows 11 workstation. My decision was whether the evidence justified blocking a destination across the lab's devices. Choosing the wrong address could block the system an analyst uses to reach the workstation.

## Follow the evidence

| Evidence | What I learned | How it affected my decision |
|---|---|---|
| Device timeline | One event identified PowerShell performing process hollowing on Notepad. The event details identified the target process ID. | I used the target process and event time to narrow the network search. |
| Remote-session details | The injection event included a **remote session initiator IP**. That field describes the origin of a remote session. | I kept the indicator pending while I looked for an outbound connection event. |
| Network telemetry | A `DeviceNetworkEvents` record showed `notepad.exe`, `ConnectionSuccess`, and a `RemoteIP` in the same second as the injection. | That record identified which destination to use for the lab indicator. |
| Live Response | The `connections` output later showed the same Notepad process and remote address, with the connection in `CLOSE_WAIT`. | This provided a second observation of the endpoint pair. It didn't establish what data had been transferred. |

### A two-row example

These host, time, process ID, and address values are fictional. They illustrate the field distinction in the investigation.

| Time (UTC) | Device | Record | Process | Address field | Value |
|---|---|---|---|---|---|
| 14:01:12 | demo-w11 | Process injection | Notepad, target PID 4100 | Remote session initiator IP | 192.0.2.10 |
| 14:01:13 | demo-w11 | ConnectionSuccess | Notepad, initiating PID 4100 | RemoteIP | 203.0.113.24 |

I would select **203.0.113.24** as the observed destination in this example. In production, a connection record alone would give me insufficient evidence for a block. I would also check the domain or service behind the IP, whether other endpoints use it, and the expected effect of blocking a shared service.

## From an incident to a detection

I enabled an hourly detection for PowerShell launching Notepad. The response requested in the lab was to collect an investigation package and mark the initiating user as compromised. I verified that Defender listed the rule as **Enabled** and **Scheduled**. To verify that a response ran, I would check its action record, device, and user. A local account can lack the Entra object ID needed for the user action.

The [process hunt](queries/powershell-child.kql) captures a lead an analyst can explain. An administrator can also open a text file in Notepad from PowerShell. For production use, I would first measure the pattern across the fleet, inspect the command line, and look for corroborating injection or network activity before automating an identity response. [Custom detection actions and identity fields](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules)

The [network hunt](queries/process-connections.kql) improves on the short-window PID lookup I used during triage. Windows can reuse a PID. Matching the device ID and process start key ties the connection to the same process instance. The query also checks that the connection followed process creation. [Process event schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) · [Network event schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)

## Where my evidence ends

My last recorded Action Center status was **package collection pending**. I can demonstrate the connection review and the submitted collection request. To document a completed collection and containment, I would retain the package completion record, verify the extracted forensic summary on the analyst workstation, and check the isolation action's final status. [Microsoft's endpoint response actions](https://learn.microsoft.com/en-us/defender-endpoint/respond-machine-alerts)

### Interview follow-ups

- **What would change your containment decision?** If the destination hosts a shared business service, I'd assess device isolation or a more precise indicator before approving an organization-wide IP block.
- **What if the network query returns no rows?** I'd check the event time and time zone, sensor reporting, and whether both tables carry the process start key. For a manual fallback, I'd compare device, process name, PID, and creation time within a narrow window.
- **What made the investigation convincing?** The alert supplied the process relationship, the network event identified the destination, and the live connection listing corroborated the endpoint pair. Each source answered a different question.
