# 품질 목표와 검증 조건

목표 수치·측정 조건의 기준 위치다. 기준일 2026-10-30. 실제 시험 결과는 실행 기록이 소유한다.
선택 근거는 [D-002/003/008/009/017/018](../decisions/decisions.md), 단계는 [전체 계획](../plans/plan.md)을 참조한다.

## 확정된 불변 조건

| ID | 기준 / 적용 범위 | 검증 방법 / 실패 기준 |
| --- | --- | --- |
| Q-SEC | 승인·서명·target·expiry·nonce·identity guard를 복구/UX 때문에 우회하지 않는다 | negative contract tests. 한 guard라도 우회하거나 secret이 log/audit에 노출되면 실패 |
| Q-STATE | terminal Assignment를 late success로 되돌리지 않고 불확실 실행을 자동 재실행하지 않는다 | state/replay/cancel/timeout/G2 tests, marker 확인. 중복 host effect 또는 terminal downgrade면 실패 |
| Q-REPORT | 지원 경로는 journal commit-before-send, Controller effect commit-before-receipt, exact verified receipt cleanup | drop/reconnect/reopen·duplicate/conflicting body·output coverage tests. gap인데 success 또는 ACK로 다른 report 삭제면 실패 |
| Q-DATA | v2 hard cut에도 local migration·legacy row·backup restore 안전성을 유지한다 | previous schema fixture, repeat migration, newer archive rejection, restore epoch·rollback rehearsal |
| Q-RESOURCE | queue/worker/process는 명시 owner·bounded 동작·cancel/shutdown을 갖는다 | full queue, disconnect, storage-full, stalled process, shutdown tests. 무한 자원/대기나 owner 누락이면 실패 |
| Q-UI | stale 응답이 다른 Job/Agent 화면을 덮지 않고 API truth와 관찰 상태를 구분한다 | fake-clock race tests + 실제 브라우저. terminal 추정·재인증 busy loop·token storage면 실패 |
| Q-SCOPE | Linux/SQLite/current path와 미지원 경로·manual 미실행을 분명히 표시한다 | docs/feature/source/release evidence 대조. build/test 존재만으로 운영 완료라 쓰면 실패 |

기존 코드의 batch/timeout/quota 값은 계약/구현 기준이며 이 문서에서 새 성능 SLA로 바꾸지 않는다.
report tombstone/nonce의 무상한 증가 등 이미 존재하는 위반 위험은 RES-004에서 명시 처리한다.

## 성능 검증 절차 — QUA-001

D-017의 [보관 실행 계획](../../.tasks/phase014/plan.md)은 부하시험 기반·기준선·대표 부하/장시간 측정과 병목1개 개선을 다룬다. [D-008](../decisions/decisions.md#d-008)은 실제 반복 기준선 후 사용자 확인으로 확정했다. 단일 Linux VM/16Agent에서 대표3회·10분 이상 soak·단절/수신정지와 Controller commit I/O 개선이 고정 수치·정확성 기준을 통과했다. [결과와 한계](../../docs/load-performance.md), [숫자 snapshot](../../docs/load-performance-summary.json), [harness](../../docs/load-testing.md)를 함께 확인한다. 이 프로필의 인수이며 지원 규모/SLA를 확대하지 않는다. 실행 증거와 자원 회수 상태는 [phase014 완료 기록](../../.tasks/phase014/task-list.md)이 소유한다.

1. exact commit+diff, release/debug build, OS/arch, CPU/RAM/disk/filesystem, SQLite 설정, network/TLS,
   heartbeat interval, Agents·동시 실행·총 Jobs, Job 길이/output bytes/chunk, catalog size를 기록한다.
2. idle 연결, heartbeat+facts/metrics, command fanout+output, API/Admin 읽기, 장시간 soak를 분리한다.
   정상 부하와 reconnect burst/slow consumer/storage pressure 같은 failure load도 구분한다.
3. warm-up·측정 기간·반복 횟수·seed와 clean-data/기존-data 조건을 고정한 reproducible harness를 준비한다.
4. heartbeat 지연/끊김, dispatch·terminal·query latency 분포, 처리량, CPU/RSS, queue high-water,
   store lock/transaction 대기, DB/journal/inbox/nonce 증가·error rate를 수집한다. stdout/secret payload는 지표로 수집하지 않는다.
5. baseline을 먼저 남기고 사용자와 D-008의 허용 지연·메모리·오류·회귀 범위를 확정한 뒤 최적화한다.
   같은 조건의 before/after, correctness regression와 soak를 함께 판정한다. 기준 자동 완화는 금지한다.

| 사례 ID | 예정된 행동 | 통과 기준 / 증거 |
| --- | --- | --- |
| QUA-AC-01 | 동일 fixture/config/seed로 baseline 반복 | 환경·raw redacted metric·측정 스크립트·재현 명령 확보. 환경이 다르거나 누락되면 비교 불가 |
| QUA-AC-02 | 승인된 representative load/soak 실행 | D-008 수치 만족 + Q-STATE/Q-REPORT 위반 없음. 미합의 수치 또는 미실행이면 성능 인수 미완료 |
| QUA-AC-03 | 측정 병목 하나를 변경하고 동일 부하 재실행 | before/after와 허용 회귀·정확성 만족. throughput만 높이고 오류/유실/중복 발생하면 실패 |
| QUA-AC-04 | cursor/증분 출력 도입 시 고정 output fixture로 비교 | 전송 bytes·요청 수·UI append 비용 비교 및 gap/duplicate 없음. full-fetch보다 개선 주장만 있으면 실패 |

## 이번 실험의 확정 수치 — D-008

- 단일2vCPU/약4GB Linux VM·SQLite·HTTPS, 실제Agent process16개.
- 대표200Jobs/800Assignments·동시Job4·fanout4·할당당4KiB,3회.
- Soak164Jobs/656Assignments,15초마다4Jobs·최소600초. 조회worker2개·응답 후1초 휴식·각601회.
- Job완료 관찰p95의 반복중앙값≥20%개선(≤6.648475668초), after최악반복<7.924691075초.
- 각API p95≤원래 baseline 최악반복×1.1, RSS≤1.5GiB, 정상 오류/중복/누락0. 기존 안전 예산과 정확성/서명/receipt 경계를 보존한다.

[정책 JSON](../../scripts/fleet_load/profiles/accepted-D008.json)이 원래 baseline checksum과 계산값을 고정한다. 계측 보완 뒤 비교쌍을 다시 만들더라도 더 느슨한 기준선을 채택하지 않는다. before/after 조건 불일치·잡음·목표 미달·필수 미실행은 합격이 아니다. 이는 이 VM/프로필의 실험 인수이며 제품 SLA가 아니다.

<a id="ui-002"></a>
## Web Admin 실제 타입 검사 — UI-002

[D-018](../decisions/decisions.md#d-018)은 P-07의 독립 단위T에서 현재 화면·기능·API를 유지한
실제 compiler 오류0과 자동 검증 연결을 확정했다. 아래는 인수 계약이며 구현 완료 표시가 아니다.
착수 전 조사에서 TypeScript5.9.3의1662개 진단/exit2를 재현했다. 보존할 기준 대상은 runtime module8개와
보조 script18개 총26개 JavaScript이며 신규 source도 검사한다. 기준 보조 script 중17개는 Node이고
`measure-output-render.js`는 browser-console 전용이다. 실행 환경은 폴더가 아닌 entrypoint/import graph로 구분한다.
기존 API surface script는 compiler가 아니다.
browser/Node program의 중복 import 진단은 합산하지 않는다. 각각 diagnostics0/exit0이며 전체 대상 union을 유지해야 합격이다.

| 사례 ID | 입력·행동 | 합격 / 불합격과 증거 |
| --- | --- | --- |
| TYP-AC-01 | locked 개발 의존성으로 전체 대상을 실제 strict compiler 검사 | diagnostics0/exit0, 버전·lock·compiler 유효 config와 checked-file manifest 보존. 기존26개/신규 대상·import graph 누락, strict 하위 flag/per-file override 완화·새 skipLibCheck·production ts-expect-error 등 억제로 만든0건은 FAIL |
| TYP-AC-02 | API/options·응답·callback·clock·인증/취소의 정상·오류 입력 | 실제 boundary에 맞는 타입, malformed/null·401/403·세대 변경·중단·불명 POST 회귀 PASS. cast로 검증 생략·권한/상태/재시도 의미 변경은 FAIL |
| TYP-AC-03 | 기존 화면/DOM/form·관찰·catalog·계정 회귀와 실제 browser | 기존209개 시험 사례의 의미 유지 및 영향 경계 tests, 정상/실패/unknown·선택/인증 이탈·pause/resume와 안전 렌더링 확인. compiler0만으로 UI PASS 아님; fixture/실 backend를 구별 |
| TYP-AC-04 | 정상 입력 및 고의 타입 오류·compiler 부재/버전 불일치·target/config 불일치·API surface 불일치 | 정상 입력exit0, 각 실패는 예상 파일/진단 또는 분류와nonzero를 확인하고 원인 제거 뒤exit0. compiler가 통과하는 surface mismatch도 실패해야 함. canonical/local gate의 중단과 CI/release dependency의 실패/skip/cancel 차단 확인. 성공 fallback·오류 필터면 FAIL |
| TYP-AC-05 | clean locked install, 실행 환경별 검사 및 static build·CI 구성 | 환경별 검사를 나눠도 전체 target union·browser-only/served URL import 유지. CI 실제 Node patch가 locked engines를 만족해야 함. dev-only 의존성·기존 platform/catalog/OIDC gate 유지, read-only PR/reusable quality job과 필수 publish dependency에 우회 없음. 로컬 동일 명령과 hosted 결과는 별도 보고 |
| TYP-AC-06 | 문서/실제 자산·산출물/자원 최종 감사 | 새 공식 binary/build 입력과 source·dist·실제 Controller HTTP 자산 digest·MIME·전체 module route/import closure 일치. source fixture만으로 대체 불가. current/계획/기존 증거·미실행과 EN/KO·index·링크·diff를 구분/동기화하고 owned 자원 회수·공유 자원 보존. UI-002를 전체 출시/RES-003/004 완료로 표시하면 FAIL |

성능 수치 D-008은 이 타입 인수의 대체 기준이 아니다. 단계와 재현/검증 방법은
[UI-002 보관 실행 계획](../../.tasks/phase015/plan.md)이, 실제 완료 결과는 [보관 task 기록](../../.tasks/phase015/task-list.md)이 소유한다.

## 아직 목표로 강제하지 않는 수치

초기 100 Agent 동시 heartbeat / 총 1000 Command Job은 workload 후보로 유지한다.
이번16Agent 실험의 수치는 D-008을 따르며, 초기100Agent/1000Job 후보의 성능 허용치는 확정하지 않았다.
`docs/release-gate.md`의 과거 ‘1000 output chunks’는 다른 작은 fixture이며 이 목표를 대체하지 않는다.
기존 catalog deterministic/timing gate는 별도이다. workflow 파일 존재와 실제 pinned-runner pass도 구분한다.

설치 5/10/30분, demo 95%, 설치 이슈 10% 등 초기 제안은 표본·환경이 없어 SLA/출시 gate가 아니다.
recovery RTO/RPO도 미합의다. 지원 보고의 durability 경계와 실제 복구 시간 측정을 먼저 확보한다.
