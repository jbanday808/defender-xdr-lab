# Defender XDR hunting queries

These read-only KQL queries explore the process and network activity described in the [case study](../case-study.md). In Defender **Advanced Hunting**, open a new query, paste one file at a time, and select **Run query**. Both files start with a seven-day window you can narrow to the incident time.

| Query | How I use the result |
|---|---|
| [PowerShell launching Notepad](powershell-child.kql) | Review the process creation, command line, and initiating account. The parent–child relationship gives me a lead to compare with the device timeline. I use the separate Defender injection event to corroborate process hollowing. |
| [Outbound connections from Notepad](process-connections.kql) | Look for successful connections within five minutes of a matching launch. The result shows the destination IP, port, and URL when available. I use this to investigate the endpoint pair and check other evidence before deciding whether to block. |

## How the network hunt matches a process

I first look for a copy of Notepad that PowerShell opened. Then I look for successful connections from that exact copy on the same workstation. Windows can reuse a process number (PID), so the query uses a separate identifier assigned each time the program starts. I added that match after the lab, where I used the device, PID, and time.

The five-minute window starts when Notepad opened. If that time is missing, the query uses the time Defender recorded the launch event. Each result shows where and when Notepad connected. To identify anything sent or downloaded, I would look for separate file or application evidence. [Process event schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) · [Network event schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)

If the connection hunt returns zero rows, I first run the process hunt to see whether the launch is present. Then I check the time range, device reporting, and whether both tables captured the process key. If a key is missing, I compare the device, process name, PID, and timestamps in a narrow window and treat the match as lower confidence.

For a scheduled custom detection built from process events, I keep the original event's `Timestamp`, `DeviceId`, and `ReportId` so Defender can tie the match to its source record. The seven-day filters here are for interactive hunting. A scheduled rule has its own frequency and lookback settings. [Microsoft's custom detection query requirements](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules)
