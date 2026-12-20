# FuneralAPK-Analysis

**English** · [한국어](README.ko.md)

> [!WARNING]
> **악성 앱입니다. 실제 휴대폰에 설치하지 마세요.** 부고장으로 위장해 문자와 연락처를 수집하고 외부 지시에 따라 문자를 발송하는 코드가 있습니다.
>
> This repository contains a **malicious Android APK** disguised as a Korean funeral notice. Do not install it on a personal or production device.

## Verdict

The APK is a smishing tool. Two connected behaviors explain that assessment. One packages incoming SMS content for upload. The other takes recipients and message text from a command, requests SMS delivery and reports the result.

**Offline dynamic analysis, 20 December 2026.** The app requested the same four permission groups twice. Even after all eight denials, both manual relaunches started a second process and attempted host lookups. The device had no external network route. No successful data transfer, command delivery or SMS transmission was observed.

[Runtime observations](#offline-dynamic-analysis) · [Chinese logs](#chinese-language-logcat-entries) · [Network indicators](#network-indicators) · [Domain history](#role-of-the-okmunj-domain) · [GitHub comment](#github-commit-and-ip-address) · [Code evidence](#observed-capabilities) · [Reassessment](#reassessing-the-original-claims) · [Defensive notes](#defensive-notes)

## Sample Information

| Field | Value |
| --- | --- |
| App label | `모바일 부고장.` |
| Package name | `ssmfss.fgherdgtert.cvfgrgrwe` |
| Version | `23.3.2.1.10` (code `1`) |
| Android SDK | Minimum 19, target 31 |
| APK size | 3,406,937 bytes |
| APK SHA-256 | `88f958648c14df2d4770a1933b8e15322981dcc036b54426f12d47d73314ea31` |
| Signing certificate SHA-256 | `fe1b43ef9d3ae81a0aa14a9074ddeeec4496f642acfdbfc3e0852d4bf88c9cb8` |
| Embedded file | `od5SIZx4bf` (2,905,204 bytes) |
| Embedded file SHA-256 | `9975385a5e82035196af03e246cb1620dc79481e9cdda66f5e41050117788f73` |

The APK first appeared in [the May 2025 revision](https://github.com/aviniy/FuneralAPK-Analysis/blob/f80a76072774877dce96966c8334f2fa80d5317b/README.md). It has the same Git blob ID, `9d2b40f24f06a51a513ee5d0ecd7ebbf9adbaaa5`, in [the May 2026 static analysis](https://github.com/aviniy/FuneralAPK-Analysis/blob/301d547df512a56688449dca34d7527860d44a6f/README.md). The archived APK and the tested file had identical SHA-256 digests. Android SDK `apksigner` verified the v1 and v2 signatures.

## Offline dynamic analysis

The initial test used the unmodified APK on one disposable Android 17 emulator (API 37) with no signed-in account or personal data. Before installation, I enabled airplane mode, disabled Wi-Fi and cellular service, and checked the IPv4 and IPv6 routing tables. Only loopback and the dummy interface remained. Android reported no active default network throughout the checks.

### First launch

| Order | Android prompt | Result |
| --- | --- | --- |
| 1–4 | Phone → Contacts → SMS → Photos, videos, music and audio | Denied all four |
| 5–8 | Same four groups, in the same order | Denied all four again |
| 9 onward | Allow the app to run in the background without battery restrictions | Denied twice. The system dialog reopened after each denial. |

Android's activity events show **53 ms** and **57 ms** between the end of one battery exemption dialog and creation of the next. These are measured gaps between system events. No funeral notice appeared during this sequence.

### Two manual relaunches

The first snapshot after denying permissions showed no running app services. I then force-stopped the app, closed the remaining system dialog and manually opened the app again. I repeated that sequence once.

| Event, measured from main process start | Relaunch 1 | Relaunch 2 |
| --- | ---: | ---: |
| Main process start (emulator UTC) | 10:02:14.114 | 10:02:41.236 |
| Android started `:remote_service` | +199 ms | +258 ms |
| Lookup failed for `www[.]okmunj[.]live` | +230 ms | +318 ms |
| Lookup failed for `github[.]com` | +236 ms | +352 ms |

Both relaunches showed two services. On the last run Android listed `AAAMainServiceBBB` and `AAARemoteServiceBBB` and a scheduled job for `AAAJobProtectServiceBBB`. The `:remote_service` suffix identifies a separate Android process on the device. The test did not establish that the job ran or that the app restarted on its own.

All seven tracked permissions stayed denied. Google Messages remained the default SMS app, the active administrator list stayed empty and the app never received a battery exemption. The launcher activity still resolved at the final check.

### Chinese-language logcat entries

A second offline test used a fresh API 37 emulator with the same APK and an English system locale. I filtered `logcat` by the app's UID and included verbose (`V`) messages. The first review had focused on exceptions and missed these entries.

| Tag | Message as logged | English translation | Count |
| --- | --- | --- | ---: |
| `Litchi服务被启动` | `启动者：boot completed` | Litchi service started. The app reports “boot completed” as the trigger. | 2 |
| `Litch` | `html找回IP` | Retrieve the IP address from HTML. | 2 |
| `Litchi服务被启动` | `启动者：AAAreceiverBBB.AAAAlarmReceiverBBB` | Litchi service started. The app names its alarm receiver as the trigger. | 8 |

The 12 entries came from the app's main process across two manual relaunches. The messages naming the alarm receiver recurred about every 10 seconds. Both “boot completed” messages appeared after a manual launch. The emulator stayed on throughout, so these messages do not establish that the app starts after a reboot.

| Event on 20 December 2026 | Relaunch 1 | Relaunch 2 |
| --- | ---: | ---: |
| `html找回IP` (UTC) | 12:11:51.540 | 12:13:00.745 |
| `www[.]okmunj[.]live` lookup failed | +27 ms | +10 ms |
| `github[.]com` lookup failed | +31 ms | +35 ms |

Both delays are measured from the log message in the same process. Each lookup failed on a separate worker thread. The wording and timing support the interpretation that the app tries to retrieve a server address from HTML. Neither attempt produced a response body. The language of the logs does not identify the developer's nationality.

## Network Indicators

Both offline tests recorded `UnknownHostException` in the main process for each host on every manual relaunch. The thread IDs and exception stacks linked the two failures to different callers.

| Indicator | Evidence | Interpretation |
| --- | --- | --- |
| `www[.]okmunj[.]live` | `AAAHttpUtilsBBB.getHtml` from `AAAMainServiceBBB$1$1.run` | The configured HTML page is a likely source of server address updates. |
| `github[.]com` | `AAAHttpUtilsBBB.getHtmlData` from `AAAMainServiceBBB$1$2.run` | The caller contains an IP extraction step. The log does not identify a repository or path. |
| `210[.]61[.]48[.]20`, port `8091` | Historical static configuration | No successful connection to this address was observed. Current ownership and availability are unknown. |

Both callers have branches that update connection settings. This suggests that the app may obtain new server addresses from retrieved content. No response body was available to test that interpretation. The exceptions alone do not establish that DNS packets left the device. **A visit to GitHub alone is insufficient evidence of infection.**

The [previous network section](https://github.com/aviniy/FuneralAPK-Analysis/blob/301d547df512a56688449dca34d7527860d44a6f/README.md#network-indicators) records the original static configuration and upload paths. The offline run could not validate those routes.

<details>
<summary>Upload paths recorded in the earlier static analysis</summary>

- `/api/upload/image-pre`
- `/api/upload/image`
- `/api/upload/image-multi`
- `/api/upload/app-icon`
- `/api/upload/contact`
- `/api/upload/sms`
- `/api/upload/app`
- `/api/logger/push`
- `/api/upload/info`
- `/api/upload/send-sms-feedback`

</details>

### Role of the okmunj domain

**The evidence points to an address lookup page.** The APK sets `AAAConstantBBB.URL_CHECK_IP` to `hxxps://www[.]okmunj[.]live/index.html` (defanged). In the embedded code, `readConfig` (260) reads this URL separately from the socket host and port. A worker (198) calls `getHtml` and can update the stored host. The socket connection uses the separate host and port (239).

All four manual relaunches produced a lookup failure for the `www` host. The GitHub lookup ran on another thread. The logs do not show which source took priority, what the page contained or whether either lookup yielded a usable address.

| Public record checked on 20 December 2026 | Result |
| --- | --- |
| [Registry RDAP](https://rdap.identitydigital.services/rdap/domain/okmunj.live) for `okmunj[.]live` | The registry returned HTTP 404, “Object not found”. This was the registry's response at lookup time. It tells us neither the website's HTTP status nor its registration history. |
| [Wayback Machine](https://archive.org/wayback/available?url=https%3A%2F%2Fwww.okmunj.live%2Findex.html&timestamp=20250307) | No snapshot of the exact page was returned for the query near 7 March 2025, the date of the GitHub comment. |
| [OTX hostname](https://otx.alienvault.com/api/v1/indicators/hostname/www.okmunj.live/general) and [domain](https://otx.alienvault.com/api/v1/indicators/domain/okmunj.live/general) | Both returned zero public threat reports (pulses). OTX also returned zero malware associations for the [hostname](https://otx.alienvault.com/api/v1/indicators/hostname/www.okmunj.live/malware) and [domain](https://otx.alienvault.com/api/v1/indicators/domain/okmunj.live/malware). |
| [urlscan.io historical search](https://urlscan.io/api/v1/search/?q=domain%3Aokmunj.live) | No indexed scan matched the domain. An empty search leaves the site's safety unresolved. |

I found no independent public report identifying this domain as malicious. I could not verify its full history in URLhaus, ThreatFox or VirusTotal. Its presence in this sample makes it relevant for incident review. No evidence established that the site itself handled commands, received stolen data or pointed to the IP in the GitHub comment. I did not contact the domain or submit a new scan.

### GitHub commit and IP address

The embedded `URL_CHECK_IP_GIT` field points to [commit `142fe80` in `long2131ss/long2131ss`](https://github.com/long2131ss/long2131ss/commit/142fe80854c1a0808c53d5b01bb6fcbc773f992b). The APK provided the full path. The runtime log identified only the host.

| Source | What it contained |
| --- | --- |
| Git commit, 19 July 2024 | A 407-byte profile README with no IP address. It was the only file in the commit. |
| [Commit comment 153398616](https://api.github.com/repos/long2131ss/long2131ss/comments/153398616), 7 March 2025 at 01:10 UTC | GitHub listed the account `long2131ss` as the repository owner. The entire comment was a single IP address, shown here as `118[.]166[.]38[.]65`. |
| Anonymous retrieval, 20 December 2026 | The [public comments API](https://api.github.com/repos/long2131ss/long2131ss/commits/142fe80854c1a0808c53d5b01bb6fcbc773f992b/comments) returned one comment. The initial HTML for the same commit said “0 commit comments” and did not contain that address. |

**The comment is a historical lead.** The app's GitHub code path reads HTML and searches for an IP address. I queried the comments API separately. No evidence showed the APK using that API, and the HTML available in 2025 is unknown. Neither test showed the app obtaining this IP or connecting to it. Its use as a command server remains unverified.

#### Network and reputation checks

[APNIC and TWNIC registration](https://twnic.rdap.apnic.net/ip/118.166.38.65) places the address on Chunghwa Telecom's HiNet network in Taiwan. [RIPEstat routing history](https://stat.ripe.net/data/routing-history/data.json?resource=118.166.38.65&starttime=2025-03-06T00:00:00&endtime=2025-03-08T00:00:00) shows [AS3462](https://wq.apnic.net/apnic-bin/whois.pl?searchtext=AS3462) announcing the address range `118.166.0.0/16` when the comment was posted. The [reverse DNS name](https://dns.google/resolve?name=65.38.166.118.in-addr.arpa&type=PTR) contained `dynamic-ip` at review time. These records cannot establish who used the address then or whether the subscriber has changed.

On 20 December 2026, [AlienVault OTX](https://otx.alienvault.com/api/v1/indicators/IPv4/118.166.38.65/general) returned zero pulses and [zero malware associations](https://otx.alienvault.com/api/v1/indicators/IPv4/118.166.38.65/malware). [Blocklist.de](https://api.blocklist.de/api/index.php?ip=118.166.38.65) returned zero attacks and reports. Its [public history](https://www.blocklist.de/en/view.html?ip=118.166.38.65) covers at most seven days. [SANS ISC](https://isc.sans.edu/api/ip/118.166.38.65?json) returned no counts or dates. I found no independent report tying this exact IP to the APK. The sources have limited historical coverage, and I could not verify the AbuseIPDB or VirusTotal history. I did not contact or scan the address.

## Packing / Loader Behavior

The visible `classes.dex` contains just three classes. The embedded file accounts for about 85% of the APK. Its header differs from a standard DEX header, but its internal section directory and method bodies were readable. The embedded code contains the classes for all activities, receivers, services and providers declared in the manifest.

| Static coverage | Count |
| --- | ---: |
| Embedded classes | 2,054 |
| Classes with the app's `AAA` prefix | 192 |
| Method bodies parsed with Androguard | 14,972 |
| Method bodies in the `AAA` subset | 935 |

<details>
<summary>Loader strings recorded in the earlier analysis</summary>

- `makeDexElements`
- `dexElements`
- `pathList`
- `getClassLoader`
- `.pobfs`
- `obfdex`
- `newobfs`
- `gtomfdex`

</details>

These counts describe parser coverage. I traced selected calls and field references to see how the app handles sensitive data. Reflection, server responses and untested branches limit what the call graph can establish.

## Observed Capabilities

The following findings come from the **embedded code**. The identifiers in parentheses are method IDs within this specific sample.

### SMS collection and sending

| Path | Evidence |
| --- | --- |
| New messages | `AAANoteReceiverBBB.onReceive` (183) reads the sender, body and timestamp, populates a request, serializes it to JSON and calls `AAAHttpUtilsBBB.uploadData` (787). The helper queues an OkHttp POST. |
| Stored messages | `getSms` (940) reads the number, body, timestamp, message type and read status. `uploadSMS` (953) packages those records for upload. |
| Incoming commands | A Java socket feeds `Connection.getData` (133) and `Demux.receive` (41). The main service passes the parsed data to the command handler (230, 224, 259, 943). |
| Outgoing messages | `handleSendSms` (941) iterates through recipients and message bodies. `sendSms` (945) requests multipart delivery. Across the command processor, there are two direct calls to `sendTextMessage` and three to `sendMultipartTextMessage`. |
| Send-result feedback | The send-result receiver (930) combines the result code, destination and task identifiers in a separate feedback request. This records the sending outcome, without proving that a recipient read the message. |

In method 183, the upload call precedes the default SMS app check. Android allows other authorized apps to receive SMS notifications and describes the ordinary `SMS_RECEIVED` broadcast as non-abortable. I found calls to `abortBroadcast` but could not verify that the app could hide messages. SMS sending requires permission, which remained denied in this test. See [Android Telephony](https://developer.android.com/reference/android/provider/Telephony) and [SmsManager](https://developer.android.com/reference/android/telephony/SmsManager).

### Other data and actions

| Area | What the code supports | Limit of the evidence |
| --- | --- | --- |
| Contacts | Query names and numbers and build an upload request (939, 950) | Contacts access was denied. |
| Images and files | Enumerate photos, report names, sizes and modification times, and send file content (937, 927, 789, 742, 743) | Access depends on storage permissions and scope. |
| Installed apps | Compare package names against a list, gather labels and upload icons (603, 938, 949, 925) | No evidence of access to another app's private account data. |
| Device information | Gather carrier, country, model, network and lock state. The code also requests a phone number and device identifiers (13, 715, 716, 720, 951). | A UUID fallback exists. [Android restricts access to IMEI](https://developer.android.com/about/versions/10/privacy/changes). |
| Location | Query the last known location and prepare coordinate fields (710, 826) | The manifest lacks both coarse and fine location permissions. No coordinates were observed. |
| Additional APKs | Download a file and invoke the Android installation UI (943, 633, 634) | Silent installation was not demonstrated. |

## High-Risk Permissions

The seven permissions checked at runtime were `READ_PHONE_STATE`, `READ_CONTACTS`, `READ_SMS`, `RECEIVE_SMS`, `SEND_SMS`, `READ_EXTERNAL_STORAGE` and `WRITE_EXTERNAL_STORAGE`. All seven remained denied in Android's package settings. AppOps also reported `ignore` for each one.

The manifest also declares internet access, package visibility, overlays, installation requests, boot handling, foreground services, battery optimization exemptions and a device administrator receiver. A manifest declaration alone does not establish that Android granted the corresponding access.

<details>
<summary>Selected manifest permissions</summary>

- `android.permission.INTERNET`
- `android.permission.READ_SMS`
- `android.permission.RECEIVE_SMS`
- `android.permission.SEND_SMS`
- `android.permission.READ_CONTACTS`
- `android.permission.READ_PHONE_STATE`
- `android.permission.READ_EXTERNAL_STORAGE`
- `android.permission.WRITE_EXTERNAL_STORAGE`
- `android.permission.SYSTEM_ALERT_WINDOW`
- `android.permission.REQUEST_INSTALL_PACKAGES`
- `android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`
- `android.permission.RECEIVE_BOOT_COMPLETED`
- `android.permission.FOREGROUND_SERVICE`
- `android.permission.BIND_DEVICE_ADMIN`
- `android.permission.QUERY_ALL_PACKAGES`

</details>

## Reassessing the original claims

| Earlier concern | Finding for this APK |
| --- | --- |
| Factory reset | The administrator XML contains an empty `device-admin` element. It declares no wipe policy. The embedded method table contains neither `wipeData` nor `wipeDevice`. See [Android device administration](https://developer.android.com/reference/android/app/admin/DevicePolicyManager#wipeData(int)). |
| System file destruction | All 22 direct `File.delete` calls were in AndroidX or OkHttp. App-specific deletion calls included SQLite row operations. No mass deletion path was established. |
| Root access | The single `Runtime.exec` call occurs in `AAAAdminActivityBBB.getRootAhth`. No direct caller of that method was found across the parsed bodies. Execution and privilege escalation remain unverified. |
| Taking over SMS or device administration | Both `OPEN_DEFAULT_SMS` and `OPEN_DEVICE_ADMIN` start as false. The scan found no direct writes to either static field. A separate command path can request an SMS role change. Neither role changed during testing. |

## Persistence / Evasion

The manifest and code include boot and home-key receivers, a one-pixel activity, foreground and auxiliary services, scheduled jobs, launcher alias changes and requests to ignore battery optimization. The runtime observations above establish repeated prompts, service starts and job registration. Reboot persistence, successful icon hiding and long-term operation remain untested.

<details>
<summary>Relevant components in the manifest</summary>

- `AAAserviceBBB.AAAMainServiceBBB`
- `AAAserviceBBB.AAARemoteServiceBBB`
- `AAAserviceBBB.AAAJobProtectServiceBBB`
- `AAAserviceBBB.AAAHeadlessNoteSendSerBBB`
- `AAAreceiverBBB.AAANoteReceiverBBB`
- `AAAreceiverBBB.AAAMNoteReceiverBBB`
- `AAAreceiverBBB.AAAMyDeviceAdminReceiverBBB`
- `AAAreceiverBBB.AAAMainReceiverBBB`
- `AAAuiBBB.AAAOnePxActivityBBB`

</details>

## Korean Targeting Indicators

The Korean-language lure and the package list in the earlier analysis support targeting of Korean Android users. The list includes caller ID, security and cryptocurrency apps.

- `com.ktcs.whowho`
- `com.estsoft.alyac`
- `com.ahnlab.v3mobilesecurity.soda`
- `com.btckorea.bithumb`
- `com.dunamu.exchange`
- `com.coinbit.global.android.exchange`
- `com.andr.evine.who`

The command processor can compare this list with installed packages. The evidence does not identify the operator's nationality or establish access to cryptocurrency balances or credentials.

## Defensive Notes

If this APK was installed on a real phone, disconnect the device from networks, check the default SMS app and active device administrators, and remove any administrator access held by the sample before uninstalling it. Review outgoing messages, carrier charges and account alerts from a trusted device. Follow [Google's Android malware removal guidance](https://support.google.com/accounts/answer/9924802?co=GENIE.Platform%3DAndroid&hl=en) if the app persists.

## Scope

I tested one APK in two disposable offline emulators. The first test covered three launches. A separate run captured verbose logs after two manual relaunches. I denied all permission prompts and sent no test messages. I reviewed the public GitHub records and network registries separately from the emulators. Behavior after permission grants, successful network access and reboot remains unverified. Both emulators were removed after testing.
