# Endpoint investigation with Microsoft Defender XDR

I earned **Microsoft Applied Skills: Defend against cyberthreats with Microsoft Defender XDR** on **November 26, 2026**, with an overall score of **84%**. The passing score was **68%**.

**James Banday** · Credential ID `733D9ACB65C61723` · [View my Microsoft certificate (PDF)](credentials/james-banday-defender-xdr.pdf) · [My credential on Microsoft Learn](https://learn.microsoft.com/en-us/users/jamesbanday-0962/credentials/applied-skill/defend-against-cyberthreats-with-microsoft-defender-xdr)

The most useful decision I made in the lab came just before I blocked an IP address. Defender showed an address beside a suspicious process, but the field identified the computer that opened a remote session. I needed to know where the process itself connected. I checked the network event for that process before creating the indicator.

**Start with the [case walkthrough](case-study.md).** It follows that decision from the alert to the connection record and ends with the questions I would ask before deploying the detection in a production SOC.

## Skills I demonstrated

| Assessment area | What I did | What I checked |
|---|---|---|
| Configure a Microsoft Defender XDR environment | Configured a Windows attack surface reduction policy to block JavaScript or VBScript from launching downloaded executables. | Verified the saved rule value and included security group. The group had no members, so enforcement on an endpoint was still untested. |
| Manage devices with Microsoft Defender for Endpoint | Created a device group for Windows clients and onboarded a Windows 11 workstation. The lab called for full remediation and streamlined connectivity. | Checked the group creation confirmation, the local onboarding success message, and the workstation's entry in Defender's device inventory. |
| Manage incidents in Microsoft Defender XDR | Followed a process-injection alert into the device timeline. Used the outbound connection evidence to configure an IP indicator. | Checked the indicator's block action, high alert severity, Execution category, and all-device scope in the lab. |
| Manage endpoint investigations | Used Live Response to inspect connections and submitted an investigation-package request. | Matched the process ID and remote endpoint against historical telemetry. The last collection status I recorded was pending. |
| Perform advanced hunting with KQL | Queried process and network events and enabled an hourly custom detection for PowerShell launching Notepad. | Verified the rule appeared as enabled and scheduled. A matching process launch is a lead that needs investigation. |

## KQL to discuss in an interview

- [PowerShell launching Notepad](queries/powershell-child.kql) finds the parent–child relationship and returns the device and initiating account fields for an analyst to review.
- [Outbound connections from the child process](queries/process-connections.kql) follows the Windows process start key across two tables. This is a reusable extension of my lab hunt, which correlated the device, process ID, and time.

Both queries are read-only and designed for Defender XDR Advanced Hunting. Open a new query, paste one file, and choose **Run query**. They use the previous seven days of telemetry, so an empty result is possible. The case walkthrough includes an illustrative record you can discuss without a Defender tenant.

## How I would explain it

> I investigated a PowerShell alert on a Windows 11 workstation. The timeline showed PowerShell injecting into Notepad. Before blocking an address, I checked which system initiated the remote session and which address Notepad contacted. The network event gave me the destination. Live Response showed the same process and endpoint. I used that evidence for the indicator and turned the process pattern into an hourly detection. In production I'd review how often this launch happens legitimately before attaching a user-risk action to it.
