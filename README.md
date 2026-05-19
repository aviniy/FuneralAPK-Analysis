# FuneralAPK-Analysis

Static analysis notes for a real Korean funeral-notice smishing APK received by the repository owner.

**Do not install or execute this APK on a real device.** The sample requests high-risk Android permissions and contains a hidden payload with SMS, contact, device-information, file/image upload, persistence, and remote-command functionality.

## Verdict

The APK is malicious. It disguises itself as a mobile funeral notice application (`모바일 부고장.`), but the embedded code behaves like Android smishing malware.

This analysis was performed statically. The APK was not executed, and the suspected C2 server was not contacted.

## Sample Information

| Field | Value |
| --- | --- |
| App label | `모바일 부고장.` |
| Package name | `ssmfss.fgherdgtert.cvfgrgrwe` |
| Version | `23.3.2.1.10` |
| Version code | `1` |
| APK SHA256 | `88f958648c14df2d4770a1933b8e15322981dcc036b54426f12d47d73314ea31` |
| Hidden payload file | `od5SIZx4bf` |
| Suspected C2 | `http://210.61.48.20:8091` |

## Packing / Loader Behavior

The visible `classes.dex` is a small loader. It contains string decoding logic using URL-safe Base64 plus XOR and dynamically loads a hidden payload from the APK.

The embedded file `od5SIZx4bf` is a DEX payload with an obfuscated header. After restoring the header for analysis, the payload contained roughly 2,054 classes.

Notable loader strings include:

- `makeDexElements`
- `dexElements`
- `pathList`
- `getClassLoader`
- `.pobfs`
- `obfdex`
- `newobfs`
- `gtomfdex`

## Network Indicators

Decoded payload constants show the following network configuration and upload routes:

- Base protocol: `http://`
- Base IP: `210.61.48.20`
- Base port: `8091`
- GitHub check URL: `https://github.com/long2131ss/long2131ss/commit/142fe80854c1a0808c53d5b01bb6fcbc773f992b`

Observed API paths:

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

The payload also contains socket-based communication logic and OkHttp-based HTTP upload logic. The HTTP client includes unsafe SSL handling patterns such as trust-all behavior and hostname verification bypass helpers.

## High-Risk Permissions

The manifest requests permissions commonly associated with credential theft, SMS interception, persistence, and device profiling:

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

## Observed Capabilities

Static analysis identified classes and command handlers related to:

- SMS collection and upload
- SMS receive monitoring
- SMS sending through `SmsManager`
- Contact collection and upload
- Device information collection
- Installed app listing
- Image and file upload
- Remote command processing
- Location lookup through Android location providers
- Socket-based command/data channel handling
- HTTP upload using OkHttp

Command-style method names observed in the payload include:

- `uploadDeviceInfo`
- `uploadContact`
- `uploadSMS`
- `handleSendSms`
- `uploadApp`
- `uploadImages`
- `transferIp`
- `updateMinio`
- `updateUpload`

## Persistence / Evasion

The payload includes multiple Android components and behaviors intended to keep the malware running:

- Boot receiver
- Device admin receiver
- Foreground service
- Remote service / inner service pattern
- Job protection service
- One-pixel activity pattern
- Home-key / system-dialog monitoring
- Battery optimization ignore request

Notable components include:

- `AAAserviceBBB.AAAMainServiceBBB`
- `AAAserviceBBB.AAARemoteServiceBBB`
- `AAAserviceBBB.AAAJobProtectServiceBBB`
- `AAAserviceBBB.AAAHeadlessNoteSendSerBBB`
- `AAAreceiverBBB.AAANoteReceiverBBB`
- `AAAreceiverBBB.AAAMNoteReceiverBBB`
- `AAAreceiverBBB.AAAMyDeviceAdminReceiverBBB`
- `AAAreceiverBBB.AAAMainReceiverBBB`
- `AAAuiBBB.AAAOnePxActivityBBB`

## Korean Targeting Indicators

The lure is a Korean funeral notice, and the payload contains references to Korean security, caller-ID, and cryptocurrency-related Android packages, including:

- `com.ktcs.whowho`
- `com.estsoft.alyac`
- `com.ahnlab.v3mobilesecurity.soda`
- `com.btckorea.bithumb`
- `com.dunamu.exchange`
- `com.coinbit.global.android.exchange`
- `com.andr.evine.who`

These indicators are consistent with a smishing campaign targeting Korean Android users.

## Defensive Notes

If this APK was installed on a real device:

1. Disconnect the device from networks if possible.
2. Check whether the app received device administrator privileges.
3. Remove device administrator privileges before uninstalling, if needed.
4. Review SMS, call, contact, financial, exchange, and telecom account activity.
5. Rotate important passwords from a separate clean device.
6. Consider a factory reset if the app cannot be removed cleanly or if sensitive accounts were accessed.

## Scope

This repository is for defensive malware analysis and awareness. It should not be used to operate, contact, modify, or repurpose the malware infrastructure.
