# RES-004 — Fleet 저장소 관찰과 새 실행 보호

상태: **미배포 구현·범위 한정 인수 완료**. 기준일: 2026-11-04.
[D-020](../../../decisions/decisions.md#d-020)과 [P-07 B-1](../../../plans/plan.md#p-07)을 따른다.
실행 단계와 완료 기록은 [보관 개발 계획](../../../../.tasks/phase017/plan.md)이 소유한다.
RES-004의 장기 보존 문제 전체 중 삭제 없이 관찰·새 실행 보호를 추가하는 첫 단위다.

## 목표와 프로필

운영자는 Fleet 저장 영역이 얼마나 커졌는지와 해당 filesystem의 현재 가용 공간을 확인한다.
Controller·Linux persistent Agent는 공간 부족 또는 가용 공간 관찰 실패/기한 초과 시
새 접수·새 실행을 막으며 기존 실행·보고·취소·정확한 receipt 정리를 이 정책으로 금지하지 않는다.

- 단일 Controller/SQLite·local artifact store와 Linux persistent Agent가 인수 대상이다.
- 데이터 경로는 bootstrap에서 확인한 immutable 값이다. UI/request body가 임의 경로를 지정하지 않는다.
- Controller DB/WAL/SHM·artifact 위치, Agent reports.sqlite3 및 task_nonces.log를 구분한다.
- Runner의 임의 file.template 목적지 전체, 모든 OS quota/mount·SLA·공간 예약은 이번 보장이 아니다.
- 기존 output/facts/metrics/log retention은 유지한다. inbox/receipt/nonce·audit·실행 이력의 새 삭제/TTL은 없다.

## 현재 구현과 차이

현재 Agent의 root disk metrics는 `/`를 대상으로 한다. Journal의4,096 reports/64 MiB와
final reserve4 reports/4 MiB는 encoded/accounted 논리 수용 한도이며 physical disk 예약이 아니다.
nonce 파일과 committed Controller inbox/receipt의 전체 상한은 없다.
data-path 관찰·순수 정책/증가량·bounded worker와 Controller/Agent bootstrap을 구현했다.
human Command/직접·catalog Runbook/Drift·remediation 승인 신규 생성, scheduled/trusted Drift와
이미 durable한 성공 remediation intent의 verification 생성에 required canonical guard를 연결했다.
예약·검증 worker는 fresh probe를 store lock 밖에서 얻고 종료 시 join한다. 검증 재개는 기존 결과/receipt와
분리되며 preserved legacy page를 cursor로 넘기고 같은 skip audit를 반복하지 않는다. 기존 live remediation v2
follow-up 미지원 경계는 확대하지 않았다. dispatch의 retained capacity/precise clock과 원자적 first claim을 연결했으며,
current-session peer profile과 최종 enqueue 재검사도 연결했다. persistent Command의 local fresh admission/start/첫 효과도 연결했다. Runbook guarded admission/start·준비 뒤 fresh 첫 효과와 Drift 첫 probe도 연결했다. live/retained duplicate 진입은 기존 owner/report를 보존하며 final receipt 정리와 영구 nonce 계약은 그대로다. 실제 Agent 선언/상대 지원 확인·API/CLI/화면도 연결했다. scoped Linux/HTTPS 두 Agent·실제 Chrome·기본 local release gate와 아래 기준의 범위 한정 인수를 통과했다. 전체 P-07 출시 인수와 배포는 별도다.
현재 계약은 [storage](../../../../docs/storage.md)와 [retention](../../../../docs/retention.md)을 먼저 적용한다.

## 관찰 계약

- filesystem의 호출 주체가 사용할 수 있는 가용 bytes와 용량, known-file의 길이/가능한 할당량,
  journal의 논리 사용량/한도를 별도 값으로 표현한다. 같은 volume의 가용 bytes를 합산하지 않는다.
- component마다 관찰 시각·가용/불가·부분/완료와 원인을 표시한다. 없는 optional WAL과 필수 경로 접근 실패를 구분한다.
- optional 파일의 확인된 부재만 `present=false`와0 bytes로 표현한다. partial 집계의 전체 bytes는 미확인이다.
  할당량은 OS가 보고한 blocks이며 sparse/preallocation·공유 extent 때문에 독점 물리 사용량이나 free와 동일하지 않다.
  같은 artifact tree의 hardlink는 중복 합산하지 않고, 다른 mount·symlink로 집계를 확장하지 않는다.
  디렉터리 관찰은 파일시스템의 원자 snapshot이 아니다. 안정된 object 생성 시각/세대를 확인할 수 없으면 growth는 unknown이다.
- 본문·secret·nonce 값·private key path를 읽어 통계를 만들지 않는다. 큰 directory/DB 집계는 bounded이며
  완료되지 않은 범위를0으로 표시하거나 전체 수집으로 주장하지 않는다.
- 증가량은 같은 scope/file/volume/관찰 세대의 두 sample에서만 계산한다. 첫 sample·재시작/교체·잘못된 시간은 unknown,
  실제 회수/파일 축소는 감소 또는 측정 세대 초기화로 구별한다. 무상한 시계열 저장은 추가하지 않는다.
- 표시용 주기 sample과 실행 전 검사 결과는 별개다. growth/breakdown의 partial이 물리 가용 공간 측정 실패와 같은 뜻은 아니다.
  가용 공간 판정에 필요한 경로/volume의 관찰이 불가·오래됐으면 신규 실행은 차단한다.
- 경고 H/W·수집 예산/주기·max-age·정수 wire/DTO 형식은 아래 S-00 기술 계약을 따른다.
  수집 비용 때문에 DB/session을 멈추거나 모든 파일을 재귀 순회하는 구현은 인수하지 않는다.

## 보호와 회복

| 조건/대상 | 필수 동작 |
| --- | --- |
| `available <= H` 또는 가용 공간 관찰 unavailable/stale | 새 Job/첫 dispatch/Agent 첫 실행 차단. typed reason, host 효과0 |
| `H < available <= W` | 경고 표시. 기존 인증/승인/nonce/admission을 통과한 새 실행은 허용 |
| `available > W` | 관찰 정상. 이것만으로 실행 권한이나 실제 write 성공을 보장하지 않음 |
| Controller 신규 Job | 생성 entrypoint별 인증·권한 후 실제 로컬 저장 위치를 확인. 거절 시 Job/Assignment·host 효과 없음 |
| 이미 승인된 queued 작업 | 부족 동안 시작하지 않음. 회복 후 기존 취소/승인/서명/기한을 재검증해 첫 실행만 진행 |
| Agent 신규 작업 | 기존 trust/target/expiry/nonce와 durable admission/start를 보존. 첫 host 효과 전에 로컬 fresh 관찰 확인 |
| 살아 있는 실행/이미 commit한 보고 | pressure를 새 재실행/강제 종료·nonce reset 사유로 쓰지 않음. 기존 owner·exact replay를 유지 |
| output/final/inbox/receipt·취소/만료·확인 후 cleanup | 이 보호 정책의 전역 차단 대상이 아님. 실제 I/O 실패가 나면 기존 실패/불확실성 계약으로 처리 |
| 이미 terminal/거절된 작업 | 공간 회복만으로 상태를 바꾸거나 자동 재실행하지 않음 |

`H/W`는 `0 < H < W`로 bootstrap에서 검증한다. 설정을 runtime에 다시 읽거나 UI로 바꾸지 않는다.
검사와 write 사이 경쟁·OS quota/inode·readonly/ENOSPC를 없앤다고 주장하지 않는다.
거절 보고조차 저장할 수 없으면 저장/terminal 성공을 위조하거나 canonical 기록을 지우지 않는다.

## 인터페이스·보안·호환성

- 기존 AgentRead 비민감 운영 metadata 조회 범위를 재사용한다. owner/admin/operator/viewer 읽기를 검증하고
  anonymous/invalid identity는 거절한다. 새로운 설정/삭제/강제 실행 권한은 추가하지 않는다.
- Controller read endpoint, 기존 Agent metrics/latest의 metadata와 읽기 전용 CLI, Overview/Agent 상세의 작은 표시를 연결한다.
  실제 route/typed DTO·reason·numeric 표현은 S-00에서 고정하고 구현 시 OpenAPI/Admin schema/client와 함께 검증한다.
- Agent 관찰은 기존 MetricsSnapshot body 경계를 사용한다. v2 envelope·서명·receipt field와 paired 정책을 유지한다.
  누락/미지원/오래된 관찰을 healthy로 대체하지 않는다. 지원하지 않는 peer/profile을 보호 없는 실행으로 fallback하지 않는다.
- 보고된 지표와 UI 상태는 dispatch authority가 아니다. 실제 Controller/Agent의 로컬 검사가 권한·서명·admission과 함께 적용된다.
- DB transaction/공용 store mutex를 잡고 FS 수집·network await하지 않는다. Background read에는 bounded owner·deadline·cancel/join이 있다.
- UI는 상태를 재계산하거나 Agent를 임의 offline 처리하지 않는다. 연결 상태와 저장소 상태는 별개다.
- 기본적으로 새 durable table은 요구하지 않는다. 기술적으로 schema가 필요하면 기존 row/nonce/receipt 보존·migration/rollback을 먼저 검증한다.

## S-00에서 고정한 기술 계약

2026-11-03 Linux x86_64/2 vCPU·일반 사용자·실제 로컬 저장 공간에서 격리 측정했다.
이 수치는 관찰/보호의 기본값과 비용 예산이며 전체 Fleet SLA·예약 용량·장기 증가 상한이 아니다.
구체 입력·raw 수치·source/자원 증거는 현재 task0002 기록이 소유한다. 이후 실패에 맞춰 자동 완화하지 않는다.

| 항목 | 고정값 / 선택 근거 |
| --- | --- |
| 차단 H | 기본256 MiB =268,435,456 bytes. 기존 논리 journal64 MiB의 합성 SQLite physical peak71,471,104 bytes를 두 배 하고 단일 보고4 MiB 여유를 더한 뒤 다음2의 거듭제곱으로 올림. 모든 동시 writer의 저장 예약은 아님 |
| 경고 W | 기본1 GiB =1,073,741,824 bytes =4H. H까지3H의 운영 경고 여유. 회복 시간이나 최대 유입률 보장 없음 |
| 설정 | `--storage-block-bytes`, `--storage-warn-bytes`를 Controller/Agent bootstrap에 제공. byte 단위 u64·`0 < H < W`,0/역전/overflow 거절. 런타임 변경·환경 재조회 없음 |
| 주기/표시 신선도 | sample15초, 표시 max-age45초. 처음/중단/재시작의 없는 sample은 unknown; peer metadata 전달은 기존 주기/소유 queue 사용 |
| 새 접수/dispatch/첫 실행 | 로컬 capacity 전용 probe. 시작부터100ms deadline, 얻은 관찰의 최대 나이1초. guard는 디렉터리/SQL 전체 집계를 하지 않음. 시계 역전/기한 초과/불가에서 fail-closed |
| 비용 근거 | Linux 세 경로 statvfs+stat200회 최대0.066118ms, metadata1,024개30회 최대4.972985ms.100ms fresh probe 예산과50ms metadata 예산은 관찰 최대보다 충분히 크며 timeout을 정상으로 대체하지 않음 |
| 표시 집계 | 주기당 metadata 최대1,024 entries·깊이4·50ms, 전체250ms. 초과는 partial. known file/volume 최대16 components/8 volumes, 무한 재귀·본문 열람 없음 |
| Agent 논리 usage | 기존 exclusive journal owner의 readonly 요청. reports/executions 각각 최대4,096행의 accounting만 집계하며 더 큰 기존 데이터는 보존하고 관찰 불가 처리. 별도 DB connection·보고 body 열람·새 삭제 없음 |
| owner/queue | 역할별 한 관찰 owner, in-flight1/대기1. 중복 요청 coalesce, 늦은 generation 폐기. cancel/shutdown 후 join; 커널/FS가 응답하지 않는 상황을 임의 성공으로 처리하지 않음 |
| 예산 회귀 | 실제 adapter의 3경로 capacity probe p95≤10ms·최대100ms,1,024 metadata p95≤25ms·최대50ms, 주기 전체≤250ms.2 vCPU 시험에서 확인하며 전체 API/RSS SLA를 새로 추가하지 않음 |

예상하지 못한 blocking FS는 전용 owner에서 격리한다. deadline 뒤 결과는 admission에 사용할 수 없으며
지연된 요청 때문에 새 worker를 무한 생성하지 않는다. syscall·프로세스 종료의 OS 한계를 숨기지 않고 owner 종료를 검증한다.

local artifact root와 Agent journal/nonce는 첫 저장 전 아직 없을 수 있다. 이 경우 확인된 직접 부모
directory의 filesystem을 관찰하며, 사용량은 명시적 absent·0 bytes·세대 없음이다. 부모도 없거나
권한/유형을 확인하지 못하면 불가다. 이미 존재하는 대상은 그 경로 자체를 측정하고, 측정 작업이
디렉터리를 만들거나 root disk/이전 sample로 대체하지 않는다. SQLite 파일을 별도 FD로 열었다
닫지 않아 기존 프로세스 잠금을 보존한다. 경로·mount의 원자 snapshot이나 공간 예약은 보장하지 않는다.

### 읽기·숫자·peer 계약

- Controller: `GET /api/storage`, AgentRead(네 역할)의 읽기 전용 진단. 신규 Job 거절은 인증·권한 뒤
  HTTP503/`storage_pressure`와 비민감 reason을 반환한다. 승인/취소/보고/receipt는 이 오류로 전역 차단하지 않는다.
- Agent: 기존 `GET /api/agents/{agent_id}/metrics/latest`의 body에 `fleet_storage` metadata를 추가한다.
  새 v2 envelope/서명/receipt field나 DB schema는 만들지 않는다. namespace는 `profile: "fleet_storage_v1"`.
  Protocol은 whole metrics2MiB/namespace16KiB를 제한하고 required nullable·정밀 숫자·중복/unknown field·역할/배열·timestamp 일관성을 검증한다. 최신 HTTP 응답의 namespace만 조회 시각으로 투영하며 DB 원본·다른 telemetry·paged history는 유지한다.45초 초과는 stale이고 기존 Agent 제한을 정상으로 올리지 않는다. missing/unsupported는 null profile·unknown/unsupported, invalid/budget은 unknown/invalid_observation이다. 이 조회는 runtime guard 지원 선언/권한이 아니다. latest 성공/인증 응답과 client 읽기는 no-store다.
- CLI: `fleet storage status` 한 읽기 명령에서 Controller와 선택한 Agent를 조회하며 JSON 출력을 제공한다.
  인증은 기존 개인 credential 흐름을 쓴다. bootstrap H/W는 `controller start`/`agent start`의 위 인자다.
- bytes/count·signed delta/elapsed-ms는 canonical10진 문자열로 전송한다. u64 범위·leading zero/overflow를 검증한다.
  UI는 BigInt/검증된 변환으로 큰 값도 정확히 표시한다. 기존 Overview/Agent panel은 활성 목적에서15초 조회·10초 request deadline을 사용한다. UI가 state를 추론하지 않고 server latest projection을 다시 읽으며, route/auth/Agent/hidden/pagehide 변경과 늦은 응답·obsolete timer는 격리한다. 전체 성능 SLA는 추가하지 않는다. 시각은 UTC ms10진 문자열과 수집 세대/관찰 상태를 명시한다.
  날짜 범위 밖·missing·형식 오류를0으로 바꾸지 않는다. 상세 파일경로 대신 고정 component/opaque volume ID만 공개한다.
- 상태는 normal/warning/blocked/unknown/stale, 집계 품질 complete/partial을 별도로 표현한다.
  두 sample의 byte 차이·시간 차이를 전달해 UI가 임의 권한/차단 상태를 계산하지 않게 한다.
- 인증된 **현재 session**에서 지원 guard profile을 보고하기 전 신규 dispatch는 유예한다. DB의 이전 session 지표는
  새 session의 지원 증거가 아니다. missing/invalid/unsupported profile을 healthy로 간주하지 않는다.
  profile 확인은 peer 지원 경계이며 보고된 free/cache를 실행 권한으로 쓰지 않는다. 실제 Controller/Agent의 fresh 로컬 검사를 적용한다.
  Agent는 기존 public HTTP identity의 `storage_guard_profile=fleet_storage_v1`도 연결마다 확인한다. 인증/TLS 필드는 strict하게 유지하고 profile만 별도 decode한다. 누락/invalid/중복/미지원은 새 실행만 거절하며 exact owner/report/receipt는 유지한다. 지원은 connect/disconnect에서 reset하고 인증·journal binding 뒤 활성화한다.
  기존 v2 paired cutover를 유지하고 이전 실행 profile의 무보호 상호운용은 추가하지 않는다.

<a id="acceptance"></a>
## 인수 기준

아래 기준을 실제 source/test·Linux/Admin 증거로 판정한다. 기록/코드 작성만으로 PASS 처리하지 않는다. 범위 한정 인수를 완료했으며 기준별 actual·실패/미실행·source 유효성은 현재 task-list의0017 진행 문서가 소유한다. manual/root·registry·배포와 전체 P-07 출시는 포함하지 않는다.

| ID | 입력·조건 | 기대 결과 / FAIL 조건 | 검증 |
| --- | --- | --- | --- |
| STO-AC-00 | 현 source/계약·stored data·루트와 data 경로·새/critical entrypoint 조사 | 현재와 계획 구별, 실제 대상·H/W/주기·비용/수치 형식이 구현 전에 고정. 임의 default/SLA면 FAIL | source/contract matrix, 격리 측정·선택 기록 |
| STO-AC-01 | 서로 다른 volume/경로, optional WAL 없음, 권한/조회 실패·partial 집계·큰 정수 | 실제 configured path·정확 단위·physical/logical 구별. 합산/0 fallback/secret read/무한 scan이면 FAIL | adapter fake path oracle·실제 private dir/FS·bounded I/O tests |
| STO-AC-02 | 첫 sample·두 sample·시간0/역전·증가/감소·재시작/교체·stale/late 결과 | 같은 scope에서만 증가량, unknown/partial/freshness 유지. 다른 세대 결합·무한 이력·조용한 정밀도 손실이면 FAIL | fake clock/identity·sampler lifetime/queue/shutdown·비용 측정 |
| STO-AC-03 | H/W 경계 -1/동일/+1, invalid config·available unknown/stale | pure 정책과 X-02 truth table 일치. startup invalid 거절, UI cache로 실행 허가하면 FAIL | Domain/Application table tests·fresh probe oracle |
| STO-AC-04 | direct/catalog Command/Runbook/Drift·scheduled/remediation 새 Job·dispatch, 다른 actor/입력 경로 | 부족/불가에서 신규 접수·host 효과0, auth/승인/기한 유지. 우회·공유 Store 전역 차단·거절인데 durable Job 생성이면 FAIL | App/Store/Controller/CLI contract·marker/file hash·raw API negative |
| STO-AC-05 | Agent 신규 admission/start·duplicate/살아 있는 owner·queued 회복·terminal/거절 작업 | 시작 전 차단·기존 owner 보존, 유효 queued 첫 실행 marker1, terminal/nonce 소비 이력 유지. 재실행/reset이면 FAIL | 실제 producer/journal fixtures·reconnect·cancel/expiry race |
| STO-AC-06 | pressure 중 기존 output/final/late report·receipt/ACK cleanup·취소, 실제 SQLite write 실패 | 보호 정책이 critical flow를 막지 않음. 실제 실패는 정직한 오류/unknown, 기존 bytes/ID/상태 보존. 삭제/가짜 성공이면 FAIL | existing durable/late/secret tests·SQLite FULL·read-only/fault oracle |
| STO-AC-07 | 인증·권한·빈/부분/오래된 상태·큰 수치·route/auth 변경·CLI/API/UI 조회 | 같은 숫자·state/reason/as-of 표시, 권한·cancel/stale guard 유지. 무인증/secret/path 노출·UI 상태 추론이면 FAIL | API/schema/compiler/Node/static build·실제 browser·CLI/API 대조 |
| STO-AC-08 | 이전 데이터·압력 중 재시작/restore·retention/replay·stale receipt | nonce/행/bytes/epoch·terminal 보존, 기존 output retention만 유지. 새 purge/TTL/nonce 재사용·성공 부활이면 FAIL | migration/restore/paired-v2·no-resurrection 회귀 |
| STO-AC-09 | 최신 fixed Linux binary·HTTPS2Agent·정상/경고/차단/회복·기존 보고·실제 Admin | source/version/digest·측정/임계값·host marker·API/UI·정리 일치. fake API/compile만으로 인수하거나 필수 NOT RUN이면 FAIL | 기존 TEST_SERVER rootless fixture·실제 FS/일반 bootstrap 설정·default local gate·최종 감사 |

실제 정책 분기는 측정한 가용 공간과 일반 bootstrap 임계값으로 시험할 수 있다. 이 시험을
실물 device ENOSPC로 표시하지 않는다. 작은 소유 임시 파일은 고정된 예산/대상 아래에서만 쓰며
호스트 남은 공간을 채우지 않는다. 물리 write 오류·fake 관찰·SQLite pager FULL은 증거에서 구분한다.

## 남겨 두는 범위

이번 인수로 committed rows/nonce의 장기 증가 자체가 사라지지 않는다. 저장 상태를 설명하고
새 실행을 통제하는 첫 단위다. 장기 보존/안전한 replay cutoff와 자동 삭제, 다른 실행 복구·HA,
전체 P-07 출시/외부 Actions·registry와 LLM은 별도 결정·계획을 유지한다.
