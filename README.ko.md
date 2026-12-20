# 모바일 부고장 APK 분석

[English](README.md) · **한국어**

> [!WARNING]
> **악성 앱입니다. 실제 휴대폰에 설치하지 마세요.** 이 저장소에는 부고장으로 위장한 악성 APK가 포함돼 있습니다. 문자와 연락처를 수집하고 외부 지시에 따라 문자를 보내는 코드가 있습니다.

## 분석 결론

이 APK는 스미싱에 쓰이는 악성 앱이다. 수신한 문자의 발신자와 본문을 서버에 보낼 수 있도록 가공한다. 또 외부에서 수신자 목록과 문구를 받아 문자 발송을 요청하고 그 결과를 보고하는 기능도 갖추고 있다.

2026년 12월 20일 **오프라인 동적 분석**에서 앱은 네 가지 권한 그룹을 같은 순서로 두 번씩 요청했다. 여덟 차례 모두 거부한 뒤 앱을 수동으로 두 번 다시 열었을 때도 매번 별도 프로세스가 시작되고 호스트 이름 조회가 이어졌다. 가상 기기에는 외부로 통하는 네트워크 경로가 없었다. 데이터 전송 성공, 명령 수신, 실제 문자 발송은 관찰되지 않았다.

[오프라인 동적 분석](#오프라인-동적-분석) · [중국어 실행 로그](#중국어-실행-로그) · [네트워크 지표](#네트워크-지표) · [도메인 조사](#okmunj-도메인의-역할) · [GitHub 댓글](#github-커밋과-댓글-ip) · [코드 분석](#정적-분석으로-확인한-기능) · [기존 의혹 재검토](#기존-의혹-재검토) · [감염 시 대응](#감염-시-대응)

## 분석 대상

| 항목 | 값 |
| --- | --- |
| 앱 표시 이름 | `모바일 부고장.` |
| 패키지 이름 | `ssmfss.fgherdgtert.cvfgrgrwe` |
| 버전 | `23.3.2.1.10` (버전 코드 `1`) |
| Android SDK | 최소 API 19, 대상 API 31 |
| APK 크기 | 3,406,937바이트 |
| APK SHA-256 | `88f958648c14df2d4770a1933b8e15322981dcc036b54426f12d47d73314ea31` |
| 서명 인증서 SHA-256 | `fe1b43ef9d3ae81a0aa14a9074ddeeec4496f642acfdbfc3e0852d4bf88c9cb8` |
| 내장 파일 | `od5SIZx4bf` (2,905,204바이트) |
| 내장 파일 SHA-256 | `9975385a5e82035196af03e246cb1620dc79481e9cdda66f5e41050117788f73` |

이 APK가 저장소에 처음 등장한 [2025년 5월 기록](https://github.com/aviniy/FuneralAPK-Analysis/blob/f80a76072774877dce96966c8334f2fa80d5317b/README.md)과 [2026년 5월 정적 분석 당시 기록](https://github.com/aviniy/FuneralAPK-Analysis/blob/301d547df512a56688449dca34d7527860d44a6f/README.md)에서 파일의 Git 객체 ID는 모두 `9d2b40f24f06a51a513ee5d0ecd7ebbf9adbaaa5`였다. 저장소에 보관된 APK와 시험에 사용한 파일의 SHA-256도 일치했다. Android SDK의 `apksigner`로 v1·v2 서명을 검증했다.

## 오프라인 동적 분석

첫 시험에서는 계정과 개인 데이터가 없는 일회용 Android 17 가상 기기(API 37)에 원본 APK를 설치했다. 설치 전에 비행기 모드를 켜고 Wi-Fi와 이동통신을 끈 뒤 IPv4·IPv6 라우팅 테이블을 확인했다. 루프백과 더미 인터페이스만 남았고, 시험 중 Android가 보고한 활성 기본 네트워크는 없었다.

### 최초 실행

| 순서 | Android가 표시한 요청 | 결과 |
| --- | --- | --- |
| 1–4번째 | 전화 → 연락처 → SMS → 사진·동영상·음악·오디오 | 모두 거부 |
| 5–8번째 | 같은 네 가지 권한 그룹을 같은 순서로 다시 요청 | 모두 거부 |
| 9번째 이후 | 배터리 사용 제한 없이 백그라운드에서 실행하도록 허용 | 두 번 거부했다. 거부할 때마다 시스템 대화상자가 다시 열렸다. |

Android의 액티비티 이벤트를 기준으로 배터리 사용 제한 예외를 요청하는 창이 닫히고 다음 창이 생성되기까지 각각 **53ms**, **57ms**가 걸렸다. 이 과정에서 부고장 화면은 나타나지 않았다.

### 수동 재실행 두 차례

권한 거부 직후 처음 확인했을 때는 실행 중인 앱 서비스가 없었다. 앱을 강제 종료하고 남아 있던 시스템 대화상자를 닫은 다음 직접 앱을 다시 열었다. 같은 절차를 한 번 더 반복했다.

| 메인 프로세스 시작을 기준으로 본 이벤트 | 1차 재실행 | 2차 재실행 |
| --- | ---: | ---: |
| 메인 프로세스 시작 시각(가상 기기 UTC) | 10:02:14.114 | 10:02:41.236 |
| Android가 `:remote_service` 시작 | +199ms | +258ms |
| `www[.]okmunj[.]live` 조회 실패 | +230ms | +318ms |
| `github[.]com` 조회 실패 | +236ms | +352ms |

두 번 모두 앱 서비스 두 개가 실행 중이었다. 마지막 확인 시 Android는 `AAAMainServiceBBB`와 `AAARemoteServiceBBB`를 실행 중인 서비스로, `AAAJobProtectServiceBBB`를 예약된 작업으로 표시했다. 이름 끝의 `:remote_service`는 기기 안의 별도 프로세스를 뜻한다. 예약된 작업의 실행 여부와 앱이 스스로 다시 시작하는지는 확인하지 못했다.

추적한 권한 일곱 개는 계속 거부 상태였다. 기본 SMS 앱은 Google 메시지로 유지됐고, 활성 기기 관리자는 없었으며, 앱은 배터리 최적화 예외를 받지 못했다. 마지막 점검에서도 Android는 런처에서 앱을 여는 액티비티를 찾을 수 있었다.

### 중국어 실행 로그

두 번째 시험에서는 시스템 언어가 영어인 새 API 37 가상 기기에 같은 APK를 설치하고 네트워크를 차단했다. 앱의 UID로 `logcat`을 필터링하고 상세 로그(`V`)까지 포함했다. 첫 검토에서는 예외 기록 위주로 살펴봐 아래 메시지를 놓쳤다.

| 태그 | 로그 원문 | 한국어 풀이 | 횟수 |
| --- | --- | --- | ---: |
| `Litchi服务被启动` | `启动者：boot completed` | Litchi 서비스가 시작됨. 앱은 시작 계기를 부팅 완료로 기록했다. | 2 |
| `Litch` | `html找回IP` | HTML에서 IP 주소를 다시 가져온다. | 2 |
| `Litchi服务被启动` | `启动者：AAAreceiverBBB.AAAAlarmReceiverBBB` | Litchi 서비스가 시작됨. 앱은 알람 리시버가 서비스를 시작했다고 기록했다. | 8 |

수동으로 두 번 다시 여는 동안 앱의 메인 프로세스에서 총 12건이 기록됐다. 알람 리시버를 언급한 메시지는 약 10초 간격으로 반복됐다. ‘부팅 완료’ 메시지 두 건은 모두 직접 앱을 연 뒤에 나왔다. 이때 가상 기기를 재부팅한 적이 없으므로 재부팅 후 자동 실행 여부는 확인할 수 없다.

| 2026년 12월 20일에 기록한 이벤트 | 1차 재실행 | 2차 재실행 |
| --- | ---: | ---: |
| `html找回IP` 출력 시각(UTC) | 12:11:51.540 | 12:13:00.745 |
| `www[.]okmunj[.]live` 조회 실패 | +27ms | +10ms |
| `github[.]com` 조회 실패 | +31ms | +35ms |

표의 시간차는 같은 프로세스에서 `html找回IP`가 출력된 시점부터 측정했다. 두 호스트의 조회 오류는 서로 다른 작업 스레드에서 발생했다. 로그 문구와 시간 순서를 보면 앱이 HTML에서 서버 주소를 얻으려 한 것으로 보인다. 두 차례 모두 응답 본문은 받지 못했다. 로그에 쓰인 언어만으로 개발자의 국적을 알 수는 없다.

## 네트워크 지표

두 차례의 오프라인 시험에서 수동으로 앱을 다시 열 때마다 메인 프로세스에 두 호스트의 `UnknownHostException`이 기록됐다. 스레드 ID와 예외 호출 스택을 대조해 각 요청을 보낸 코드를 구분했다.

| 지표 | 근거 | 해석 |
| --- | --- | --- |
| `www[.]okmunj[.]live` | `AAAMainServiceBBB$1$1.run`에서 `AAAHttpUtilsBBB.getHtml` 호출 | 설정에 지정된 HTML 페이지에서 서버 주소를 갱신하려 한 것으로 보인다. |
| `github[.]com` | `AAAMainServiceBBB$1$2.run`에서 `AAAHttpUtilsBBB.getHtmlData` 호출 | 호출부에 IP 주소를 추출하는 단계가 있다. 로그에는 저장소와 경로가 나오지 않았다. |
| `210[.]61[.]48[.]20`, 포트 `8091` | 이전 정적 분석에서 확인한 설정값 | 연결에 성공한 기록은 없다. 현재 소유자와 서비스 운영 여부는 확인하지 않았다. |

두 호출부 모두 조건에 따라 연결 설정을 갱신한다. 실제 응답 본문이 없어 어떤 주소를 가져오는지 검증할 수 없었다. 예외 기록만으로는 DNS 패킷이 기기 밖으로 나갔는지도 알 수 없다. **GitHub에 접속한 기록만으로 감염을 판단할 수 없다.**

[이전 분석의 네트워크 항목](https://github.com/aviniy/FuneralAPK-Analysis/blob/301d547df512a56688449dca34d7527860d44a6f/README.md#network-indicators)에 당시 설정값과 업로드 경로가 남아 있다. 오프라인 시험에서는 해당 경로가 작동하는지 확인하지 못했다.

<details>
<summary>이전 정적 분석에서 확인한 업로드 경로</summary>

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

### okmunj 도메인의 역할

**앱이 서버 주소를 확인하거나 갱신할 때 참조하는 페이지로 추정된다.** APK의 `AAAConstantBBB.URL_CHECK_IP`에는 `hxxps://www[.]okmunj[.]live/index.html`이 들어 있다. 실수로 접속하지 않도록 주소 표기를 바꿨다.

내장 코드의 `readConfig`(260)는 이 URL과 소켓 연결용 호스트·포트를 각각 읽는다. 작업 스레드의 메서드(198)는 `getHtml`로 페이지를 요청하고 조건에 따라 저장된 호스트를 바꾼다. 실제 소켓 연결 메서드(239)는 별도로 읽어 둔 호스트와 포트를 사용한다.

두 차례의 시험에서 수동으로 앱을 다시 연 횟수는 모두 네 번이다. 매번 `www`가 붙은 호스트의 IP 주소를 알아내지 못했다. GitHub 조회는 별도 스레드에서 이뤄졌다. 어느 쪽을 우선하는지, 해당 페이지에 무엇이 적혀 있었는지, 실제로 접속에 쓸 주소를 얻었는지는 이 기록으로 알 수 없다.

| 2026년 12월 20일에 확인한 공개 자료 | 조회 결과 |
| --- | --- |
| `okmunj[.]live`의 [도메인 등록 정보(RDAP)](https://rdap.identitydigital.services/rdap/domain/okmunj.live) | 등록기관이 HTTP 404와 `Object not found`를 반환했다. 이는 조회 시점에 등록 정보를 찾지 못했다는 뜻이다. 웹사이트의 응답 상태나 과거 등록 이력은 알 수 없다. |
| [인터넷 아카이브](https://archive.org/wayback/available?url=https%3A%2F%2Fwww.okmunj.live%2Findex.html&timestamp=20250307) | GitHub 댓글이 작성된 2025년 3월 7일을 기준으로 해당 페이지의 보존본을 조회했으나 결과가 없었다. |
| OTX의 [호스트](https://otx.alienvault.com/api/v1/indicators/hostname/www.okmunj.live/general) 및 [도메인](https://otx.alienvault.com/api/v1/indicators/domain/okmunj.live/general) 기록 | 공개 위협 보고서(Pulse)는 각각 0건이었다. [호스트](https://otx.alienvault.com/api/v1/indicators/hostname/www.okmunj.live/malware)와 [도메인](https://otx.alienvault.com/api/v1/indicators/domain/okmunj.live/malware)에 연결된 악성코드 기록도 각각 0건이었다. |
| [urlscan.io의 과거 검사 기록](https://urlscan.io/api/v1/search/?q=domain%3Aokmunj.live) | 도메인이 포함된 공개 검사 결과를 찾지 못했다. 기록 부재만으로 안전 여부를 판단할 수 없다. |

이 도메인을 악성으로 지목한 독립적인 공개 신고 자료는 찾지 못했다. URLhaus·ThreatFox·VirusTotal의 전체 이력은 확인하지 못했다. 이 도메인은 해당 APK의 감염 여부를 조사할 때 참고할 만한 단서다. 사이트가 명령을 내리거나 탈취한 정보를 받았다는 증거는 없다. GitHub 댓글의 IP를 가리켰는지도 확인되지 않았다. 해당 도메인에 직접 접속하거나 새 검사를 의뢰하지 않았다.

### GitHub 커밋과 댓글 IP

내장 코드의 `URL_CHECK_IP_GIT`는 [`long2131ss/long2131ss` 저장소의 커밋 `142fe80`](https://github.com/long2131ss/long2131ss/commit/142fe80854c1a0808c53d5b01bb6fcbc773f992b)을 가리킨다. 전체 경로는 APK에서 확인했다. 실행 로그에는 호스트 이름만 남아 있었다.

| 출처 | 확인한 내용 |
| --- | --- |
| 2024년 7월 19일 Git 커밋 | 프로필용 README 한 파일만 들어 있었다. 크기는 407바이트였고 본문에 IP 주소는 없었다. |
| 2025년 3월 7일 01:10 UTC에 작성된 [커밋 댓글 153398616](https://api.github.com/repos/long2131ss/long2131ss/comments/153398616) | GitHub는 작성 계정 `long2131ss`를 저장소 소유자로 표시했다. 댓글 전문은 IP 주소 `118[.]166[.]38[.]65` 하나였다. |
| 2026년 12월 20일 비로그인 조회 | [공개 댓글 API](https://api.github.com/repos/long2131ss/long2131ss/commits/142fe80854c1a0808c53d5b01bb6fcbc773f992b/comments)는 댓글 한 건을 반환했다. 같은 커밋의 최초 HTML에는 ‘0 commit comments’라고 표시됐고 해당 주소가 없었다. |

**댓글의 IP는 과거에 게시된 단서다.** 앱에는 GitHub의 HTML을 읽고 IP 주소를 찾는 코드가 있다. 이번 조사에서 댓글은 별도로 API를 조회해 확인했다. 앱이 이 API를 사용했다는 증거는 없으며 2025년 당시 HTML에 댓글이 포함됐는지도 알 수 없다. 두 시험 모두 앱이 이 IP를 얻거나 접속하는 모습은 관찰되지 않았다. 명령 서버로 쓰였는지 역시 확인되지 않았다.

#### 댓글 IP의 소속과 신고 이력

[APNIC·TWNIC 등록 정보](https://twnic.rdap.apnic.net/ip/118.166.38.65)에 따르면 이 주소는 대만 중화전신(Chunghwa Telecom)의 HiNet 망에 속한다. [RIPEstat 라우팅 이력](https://stat.ripe.net/data/routing-history/data.json?resource=118.166.38.65&starttime=2025-03-06T00:00:00&endtime=2025-03-08T00:00:00)을 보면 댓글 작성 당시 [AS3462](https://wq.apnic.net/apnic-bin/whois.pl?searchtext=AS3462)가 `118.166.0.0/16` 대역의 경로를 공지했다. 조사 시점의 [역방향 DNS 이름](https://dns.google/resolve?name=65.38.166.118.in-addr.arpa&type=PTR)에는 `dynamic-ip`가 포함돼 있었다. 당시 사용자나 이후 가입자 변경 여부는 이 자료로 특정할 수 없다.

2026년 12월 20일 [AlienVault OTX의 공개 위협 보고서](https://otx.alienvault.com/api/v1/indicators/IPv4/118.166.38.65/general)와 [악성코드 연관 기록](https://otx.alienvault.com/api/v1/indicators/IPv4/118.166.38.65/malware)은 각각 0건이었다. [Blocklist.de](https://api.blocklist.de/api/index.php?ip=118.166.38.65)의 공격 및 신고 건수도 0건이었지만 [공개 이력](https://www.blocklist.de/en/view.html?ip=118.166.38.65)의 조회 범위는 최대 7일이다. [SANS ISC](https://isc.sans.edu/api/ip/118.166.38.65?json)는 건수와 날짜를 반환하지 않았다. 이 IP를 해당 APK와 직접 연결한 독립적인 보고서는 찾지 못했다. 자료별로 과거 기록의 범위가 제한적이며 AbuseIPDB와 VirusTotal 이력은 검증하지 못했다. 해당 IP에 접속하거나 스캔하지 않았다.

## 패킹과 로더

겉으로 보이는 `classes.dex`에는 클래스가 세 개뿐이다. 반면 APK 크기의 약 85%를 차지하는 내장 파일에는 매니페스트에 선언된 액티비티·리시버·서비스·프로바이더 클래스가 모두 들어 있다. 내장 파일의 헤더는 표준 DEX와 달랐으나 내부 섹션 정보와 메서드 본문을 읽을 수 있었다.

| 정적 분석 범위 | 개수 |
| --- | ---: |
| 내장 클래스 | 2,054 |
| 앱 고유의 `AAA` 접두사가 붙은 클래스 | 192 |
| Androguard로 읽은 메서드 본문 | 14,972 |
| 그중 `AAA` 클래스에 속한 메서드 본문 | 935 |

<details>
<summary>이전 분석에서 확인한 로더 관련 문자열</summary>

- `makeDexElements`
- `dexElements`
- `pathList`
- `getClassLoader`
- `.pobfs`
- `obfdex`
- `newobfs`
- `gtomfdex`

</details>

위 수치는 파서가 읽어 낸 범위를 나타낸다. 민감한 정보를 처리하는 과정을 확인하기 위해 주요 호출과 필드 참조를 추적했다. 리플렉션으로 호출하는 코드, 서버 응답에 따라 달라지는 동작, 실행하지 않은 분기는 호출 관계만으로 확정하기 어렵다.

## 정적 분석으로 확인한 기능

아래 내용은 **내장 코드**를 분석한 결과다. 괄호 안 번호는 이 APK에 들어 있는 메서드의 식별자다.

### 문자 수집과 발송

| 처리 단계 | 코드에서 확인한 내용 |
| --- | --- |
| 새 문자 수신 | `AAANoteReceiverBBB.onReceive`(183)가 발신자·본문·시각을 읽어 요청 객체를 만들고 JSON으로 변환한 뒤 `AAAHttpUtilsBBB.uploadData`(787)를 호출한다. 이 메서드는 OkHttp의 POST 요청을 대기열에 넣는다. |
| 저장된 문자 조회 | `getSms`(940)가 번호·본문·시각·메시지 유형·읽음 여부를 읽는다. `uploadSMS`(953)는 이 기록을 업로드할 형태로 묶는다. |
| 외부 명령 수신 | Java 소켓에서 읽은 데이터가 `Connection.getData`(133)와 `Demux.receive`(41)를 거친다. 메인 서비스는 해석한 데이터를 명령 처리부로 넘긴다(230, 224, 259, 943). |
| 문자 발송 | `handleSendSms`(941)가 수신자와 본문을 차례로 처리하고 `sendSms`(945)가 분할 발송을 요청한다. 명령 처리부 전체에서 `sendTextMessage`를 직접 호출하는 지점 두 곳과 `sendMultipartTextMessage`를 호출하는 지점 세 곳을 확인했다. |
| 발송 결과 보고 | 발송 결과 리시버(930)가 결과 코드·목적지·작업 식별자를 묶어 별도 보고 요청을 만든다. 이 기록으로 상대방이 문자를 읽었는지는 알 수 없다. |

메서드 183에서는 기본 SMS 앱인지 검사하기 전에 업로드 함수를 호출한다. Android에서는 권한이 있는 다른 앱도 문자 수신 알림을 받을 수 있다. 일반 `SMS_RECEIVED` 브로드캐스트는 중간에 전파를 중단할 수 없다. 코드에 `abortBroadcast` 호출이 있지만 문자를 실제로 숨길 수 있는지는 확인하지 못했다. 발송에 필요한 SMS 권한은 시험 내내 거부 상태였다. 관련 동작은 Android의 [Telephony](https://developer.android.com/reference/android/provider/Telephony)와 [SmsManager](https://developer.android.com/reference/android/telephony/SmsManager) 문서에서 확인할 수 있다.

### 그 밖의 데이터와 동작

| 항목 | 코드에서 확인한 기능 | 확인 범위와 한계 |
| --- | --- | --- |
| 연락처 | 이름과 번호를 조회해 업로드 요청 구성(939, 950) | 연락처 접근을 거부했다. |
| 이미지와 파일 | 사진 목록 조회, 파일명·크기·수정 시각 보고, 파일 내용 전송(937, 927, 789, 742, 743) | Android의 저장소 접근 범위와 허용된 권한에 따라 달라진다. |
| 설치된 앱 | 패키지 목록 대조, 앱 이름 수집, 아이콘 업로드(603, 938, 949, 925) | 다른 앱에 저장된 비공개 계정 정보에 접근했다는 증거는 없다. |
| 기기 정보 | 통신사·국가·모델·네트워크·잠금 상태 수집, 전화번호와 기기 식별자 요청(13, 715, 716, 720, 951) | 식별자 대신 UUID를 쓰는 경로가 있다. [Android는 IMEI 접근을 제한한다.](https://developer.android.com/about/versions/10/privacy/changes) |
| 위치 | 마지막으로 확인된 위치 조회 및 좌표 필드 구성(710, 826) | 매니페스트에는 대략적 위치와 정확한 위치 권한이 모두 빠져 있다. 시험에서 좌표는 관찰되지 않았다. |
| 추가 APK | 파일 다운로드 후 Android 설치 화면 호출(943, 633, 634) | 사용자 확인 없이 설치할 수 있는지는 검증되지 않았다. |

## 주요 권한

실행 중 추적한 권한은 `READ_PHONE_STATE`, `READ_CONTACTS`, `READ_SMS`, `RECEIVE_SMS`, `SEND_SMS`, `READ_EXTERNAL_STORAGE`, `WRITE_EXTERNAL_STORAGE`다. Android 패키지 설정에서 일곱 개 모두 거부 상태를 유지했다. AppOps도 각 항목에 `ignore`를 표시했다.

매니페스트에는 인터넷 접근, 설치된 패키지 조회, 다른 앱 위에 표시, 패키지 설치 요청, 부팅 이벤트 처리, 포그라운드 서비스, 배터리 최적화 예외 요청 및 기기 관리자 리시버도 선언돼 있다. Android가 실제로 허용한 범위는 별도로 확인해야 한다.

<details>
<summary>매니페스트에 선언된 주요 권한</summary>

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

## 기존 의혹 재검토

| 기존 의혹 | 이번 APK에서 확인한 내용 |
| --- | --- |
| 기기 초기화 | 관리자 XML의 `device-admin` 요소가 비어 있으며 초기화 정책이 선언돼 있지 않다. 내장 메서드 목록에서도 `wipeData`와 `wipeDevice`를 찾지 못했다. [Android 기기 관리 문서](https://developer.android.com/reference/android/app/admin/DevicePolicyManager#wipeData(int))에서 초기화 조건을 확인할 수 있다. |
| 시스템 파일 파괴 | `File.delete` 직접 호출 22곳은 모두 AndroidX 또는 OkHttp에 있었다. 앱 자체 코드에는 SQLite 행 삭제 등이 있었다. 파일을 대량으로 지우는 경로는 확인되지 않았다. |
| 루트 권한 획득 | `Runtime.exec`를 호출하는 유일한 곳은 `AAAAdminActivityBBB.getRootAhth`다. 분석한 메서드 본문에서 이 메서드를 직접 호출하는 곳은 찾지 못했다. 실행 여부와 권한 상승 성공 여부는 확인되지 않았다. |
| 기본 SMS 앱 또는 기기 관리자 권한 탈취 | `OPEN_DEFAULT_SMS`와 `OPEN_DEVICE_ADMIN`의 초기값은 모두 거짓이다. 두 정적 필드에 값을 직접 쓰는 코드는 찾지 못했다. 별도의 명령 처리 경로에서 기본 SMS 앱 변경을 요청할 수 있다. 시험 중 두 설정은 바뀌지 않았다. |

## 실행 유지와 노출 회피

매니페스트와 코드에서 부팅 및 홈 키 리시버, 1픽셀 액티비티, 포그라운드 서비스와 보조 서비스, 작업 예약, 런처 별칭 변경, 배터리 최적화 예외 요청을 확인했다. 실행 중에는 대화상자 반복 표시, 서비스 시작, 작업 등록을 관찰했다. 재부팅 후 자동 실행, 아이콘 숨김 성공 여부, 장시간 동작은 시험하지 않았다.

<details>
<summary>매니페스트에 등록된 관련 구성 요소</summary>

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

## 한국 사용자를 겨냥한 정황

한국어 부고장으로 위장한 점과 이전 분석에서 확인한 패키지 목록을 보면 한국의 Android 사용자가 표적이었을 가능성이 있다. 목록에는 발신자 정보 확인 앱, 보안 앱, 가상자산 거래소 앱이 포함돼 있다.

- `com.ktcs.whowho`
- `com.estsoft.alyac`
- `com.ahnlab.v3mobilesecurity.soda`
- `com.btckorea.bithumb`
- `com.dunamu.exchange`
- `com.coinbit.global.android.exchange`
- `com.andr.evine.who`

명령 처리부는 이 목록을 기기에 설치된 패키지와 대조할 수 있다. 이 정보로 운영자의 국적을 특정하거나 거래소 잔액과 로그인 정보에 접근했다고 판단할 수는 없다.

## 감염 시 대응

실제 휴대폰에 설치했다면 먼저 네트워크 연결을 끊는다. 기본 SMS 앱과 활성 기기 관리자를 확인하고, 이 앱에 기기 관리자 권한이 있다면 해제한 뒤 앱을 삭제한다. 신뢰할 수 있는 기기에서 발신 문자 내역, 통신 요금, 계정 보안 알림을 점검한다. 문제가 계속되면 [Google의 Android 악성 소프트웨어 삭제 안내](https://support.google.com/accounts/answer/9924802?co=GENIE.Platform%3DAndroid&hl=ko)를 따른다.

## 분석 범위

APK 한 개를 일회용 오프라인 가상 기기 두 대에서 시험했다. 첫 기기에서는 최초 실행과 두 차례의 수동 재실행을 관찰했다. 두 번째 기기에서는 두 차례 수동 재실행 후 상세 로그를 수집했다. 권한 요청은 모두 거부했고 시험 문자는 보내지 않았다. GitHub 공개 기록과 네트워크 등록 자료는 가상 기기와 별개로 조회했다. 권한을 허용하거나 외부 통신에 성공했을 때의 동작과 재부팅 후 동작은 검증하지 못했다. 시험을 마친 뒤 두 가상 기기를 삭제했다.
