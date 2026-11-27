# Tracing a suspicious process to its outbound connection

Defender raised a suspicious process-injection alert on a Windows 11 lab workstation. The device timeline identified PowerShell as the injecting process and Notepad as the target of process hollowing. I needed to determine which destination the target process contacted before creating a block indicator.

## How I investigated

1. **I started with the timeline.** The injection event gave me the target process ID (PID) and the event time. It also showed a remote-session initiator IP, which describes where the session originated.
2. **I checked the process's network telemetry.** I searched `DeviceNetworkEvents` for the device and process IDs from the timeline. I found a `ConnectionSuccess` event for the Notepad PID around the same time. Its `RemoteIP` field identified the destination. [Microsoft's network event field reference](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)
3. **I later corroborated the destination in Live Response.** The live connection list showed the same Notepad PID and remote address in `CLOSE_WAIT`. I had a second observation of the connection. The socket state alone left the contents of any transfer unknown.

### Worked example

The device name, PID, timestamps, and IP addresses below are fictional. The field names illustrate the distinction I made in the lab.

| Time (UTC) | Device | Event | Notepad PID | Address field | Value |
|---|---|---|---|---|---|
| 14:01:12 | demo-w11 | Process injection | 4100 (target) | Remote session initiator IP | `192.0.2.10` |
| 14:01:13 | demo-w11 | ConnectionSuccess | 4100 (initiating process) | `RemoteIP` | `203.0.113.24` |

In this example, `203.0.113.24` is the outbound destination. The two records answer different questions about the same process.

## What I configured and verified

| Lab action | What I verified |
|---|---|
| IP indicator | Defender showed **Block execution**, a **High** severity alert in the **Execution** category, and scope set to **All devices**. This established the saved lab configuration. |
| Custom detection | I created an hourly rule for PowerShell launching Notepad and verified **Enabled** and **Scheduled**. Those statuses show the rule was available to run. A resulting alert or response would have its own record. |
| Investigation package | I submitted the request. Action Center still showed **Package collection pending** in my last check. I would use a completed action record, the extracted forensic summary, and the separate isolation status to substantiate collection and containment. |

## How I would apply this in a SOC

- **Validate an IP block before broad rollout.** I would identify the domain or service behind the destination, check which other endpoints use it, and assess the impact of blocking a shared service. The lab connection established where the process connected. Malicious ownership would require separate evidence.
- **Tune the detection before automating an identity response.** Legitimate administrative work can also produce a PowerShell-to-Notepad launch. I would review the command line, check how often the pattern occurs, and look for supporting activity such as the independent injection event. I would also verify that the initiating account resolves to the identity the response targets. [Microsoft's custom detection requirements](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules)
- **Verify the endpoint action.** I would record the action's final status and tie it to the device and incident. A pending collection belongs in the handoff so the next analyst knows what evidence is outstanding. [Microsoft's endpoint response actions](https://learn.microsoft.com/en-us/defender-endpoint/respond-machine-alerts)

## Interview questions I would expect

- **How did you choose the IP?** I used the Notepad network event's `RemoteIP` and corroborated it in Live Response. The remote-session field showed where the session began.
- **How would you make the network hunt more reliable?** I used device, PID, and event time in the lab. Windows can reuse PIDs, so I would match process instance IDs when those fields are populated. [KQL query notes](queries/README.md)
- **What would you check after enabling the rule?** I would review its runs and matches, then inspect any generated alert and the associated device or identity action record.
