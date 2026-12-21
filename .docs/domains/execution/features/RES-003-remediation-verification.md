# RES-003 A-2 — 정책 수정 결과 확정과 재검증

상태: **A-2 범위 한정 인수 완료**. 기준일: 2026-11-22.
[D-021](../../../decisions/decisions.md#d-021), [P-07 A-2](../../../plans/plan.md#p-07),
[범위 한정 인수 기록](../../../../.tasks/phase018/task0014-0001.md)을 연결한다. 기존 DRF-001과 GOAL-05를 완성하는 한 단위다.

## 사용자 결과와 적용 범위

운영자가 정책 위반의 수정 Runbook을 승인하면 실제 v2 완료 보고가 수정 요청 상태와 함께 저장된다.
성공만으로 정책 위반을 해결 처리하지 않는다. 저장된 성공에서 재검증 Job을 하나 만들고,
수정 이후의 새 검증 결과가 일치할 때만 해당 수정 요청과 원래 위반 기록을 해결한다.

- 단일 Controller·SQLite·local artifact·Linux persistent Agent가 대상이다.
- 기존 승인된 remediation Runbook의 기존 실행·산출물·비밀 보고 프로필을 재사용한다.
  일반 산출물은 기존 한도/검증을 적용하고 SecretRef가 있는 문서는 기존 body-free 경계를 유지한다.
- 정책 등록·위반 수집·제안·승인·TaskStarted·재검증 생성/해결 기반은 재구현하지 않는다.
- Drift 실행 자체의 admission/restart recovery, direct one-shot, Postgres runtime, 자동 수정 재실행,
  TTL/삭제·nonce compaction·HA·전체 P-07 출시 인수는 제외한다.

## 현재 구현과 부족한 연결

`commit_authenticated_task_lifecycle_report`는 TaskStarted의 remediation 전이를 이미 준비한다.
기존 기준선에서는 `commit_authenticated_final_result_report_with_artifact_store`가 final effect에
`ControllerPreparedRemediation`을 넣지 않아 SQLite가 이를 `inbox final follow-up effects unsupported`로
거절했다. 현재 checkout은 진행 중인 작업의 canonical 상태에서 전이를 준비해 기존 transaction에 연결한다.
실제 인증 WebSocket과 Linux 시험에서 해당 경로의 저장 및 결과 확인을 검증했다.

Application의 `PrepareRemediationExecutionTransition`, Store의 원자 final-effect port,
`CreateRemediationVerificationJob`, bounded verification worker와 fresh-evidence resolution은 존재한다.
일부 시험은 준비된 effect를 직접 주입하므로 실제 WebSocket 연결의 성공 근거로 대신할 수 없다.
현재 checkout은 실제 verification final과 evidence의 어느 쪽이 나중에 저장되더라도 기존 해결 use case를
호출하고 resolved 이후 exact replay를 무효과로 처리한다. 인수 기록은 정상 흐름, 장애·압력, 늦은 보고의 증거를 각각 연결한다.

## 결과 저장과 저장 확인

- 인증된 Agent·Controller namespace·Job/Task·canonical Runbook·원래 승인/대상과 상태를 확인한다.
  요청/보고의 자기 선언을 remediation·secret·권한 근거로 쓰지 않는다.
- 정상 final은 Assignment/Job aggregate·수정 요청 전이·필요 산출물 metadata·audit·inbox marker를
  기존 canonical transaction에서 함께 확정한다. 준비 시 읽은 상태는 transaction에서 다시 대조한다.
- 성공은 `running → succeeded_pending_verify`까지만 전이한다. 실패·취소·만료와 시작 전 거절/G2는
  기존 Domain/Assignment 계약에 맞는 종료 상태로 수렴하며 새 재검증을 만들지 않는다.
- exact report key/body의 재전송은 effect·artifact put·audit를 반복하지 않는다. 수정 요청이 나중에
  resolved가 되어도 이미 commit된 보고의 저장 확인 재생은 가능해야 한다. 같은 key의 다른 body는 거절한다.
- 저장 확인은 effect/disposition commit 뒤 별도 기존 signed receipt 경로로 persist/replay한다.
  보고 저장이나 receipt 전송을 새 재검증 Job 생성의 공간 확인·네트워크 성공에 종속시키지 않는다.
- pending final 복구도 같은 준비/commit 규칙을 사용한다. 지원하지 않던 과거 pending row는 현재의
  owner·원문·상태·지원 프로필 검증을 통과한 경우에만 처리하며 잘못된 row를 삭제/재작성하지 않는다.

## 재검증 생성과 해결

1. durable `succeeded_pending_verify`와 기존 Job correlation이 재개 근거다. process-local 알림은 힌트다.
2. 기존 correlation은 새 공간 보호 검사 없이 같은 Job을 반환한다. 새 생성만 fresh 공간 검사와
   canonical transaction을 거치며, 부족하면 성공 보고/receipt를 보존한 채 대기한다.
3. 단절·알림 유실·Controller 재시작·중복 worker pass 뒤에도 하나의 correlation/verification Job만 남는다.
   기존 bounded page100·30초 주기와 cancel/join owner를 재사용하고 근거 없이 수치를 바꾸지 않는다.
4. 원래 Agent·policy ID/version·수정 실행·verification Job/Task·origin drift ID를 대조한다.
   정책 version 불일치나 Agent 비활성·기한 초과는 안전하게 멈추며 새 정책으로 바꿔 실행하지 않는다.
5. remediation execution 성공 뒤 생성된 verification Job의 성공 terminal과 같은 Job/Task,
   Agent, policy/version에 정확히 연결된 compliant evidence가 있어야 resolve한다. v2 drift evidence
   body에는 Agent timestamp가 없으며 Controller가 보고 수신 시각을 persisted `checked_at`으로 기록한다.
   Freshness를 위해 evidence `checked_at`과 verification Job `created_at` 모두 execution completion보다
   이르지 않아야 한다. 저장 정밀도는 초 단위이므로 동초 equality를 허용한다. successful persisted
   assignments와 exact Job/Task correlation도 확인한다. evidence/final 수신 순서가 뒤바뀌거나 재시작해도
   같은 결론이어야 한다. 실패/unknown/다른 Job·Task·대상 evidence와 성공 result만으로는
   resolve하지 않는다. 같은 Agent의 더 새로운 별도 위반 기록도 덮지 않는다.
6. 재검증이 실패·취소·만료되거나 결과 불명인 경우 해결하지 않는다. 기존 correlation을 새 Job으로
   갈아 끼우거나 수정 Runbook/검증을 자동 재실행하지 않는다. 새 시도 UX는 후속이다.

## 확정된 늦은 보고 정책

사용자는 **종료 상태 보존·저장 확인만**을 선택했다. 적용 대상은 canonical Assignment가 실제 dispatch된 뒤
`canceled`가 됐거나 `failed/execution_outcome_unknown`으로 끝난 승인된 remediation Runbook의 final이다.

- 기존 terminal/reason/completion time·Job·remediation 상태와 산출물을 유지하고 새 verification을 만들지 않는다.
- 원래 신원·namespace·Job/Task·보고 key/body·canonical 프로필·출력 coverage/size 검증을 통과해야 한다.
  일반 산출물 body는 새 put/공개 없이 처리하며 secret body는 빈 body도 계속 거절한다.
- 한 번의 redacted audit와 exact inbox digest/disposition을 durable commit한 뒤 signed stored receipt를 보낸다.
  receipt는 무효과 보관 확인이며 성공 판정·승인·재실행 허가가 아니다.
- 미전송 취소·다른 terminal/reason·잘못된 owner·변조·출력 누락은 이 예외로 수용하지 않는다.
  실패/충돌 자체를 삭제·성공·저장 확인으로 숨기지 않는다. output/lifecycle의 기존 규칙도 우회하지 않는다.

## 보안·호환성·화면

기존 v2 envelope/서명/nonce/receipt·개인 권한·SecretRef body-free·저장 한도·terminal 정책을 유지한다.
새 wire version/legacy fallback·수동 lifecycle 조작 API·새 primitive·runtime 설정 editor를 추가하지 않는다.
새 schema가 실제로 필요해지면 기존 데이터/migration/rollback 영향을 제시하고 해당 결정을 먼저 확인한다.
기본 설계는 현재 schema/port/correlation을 재사용한다.

기존 Remediations·Job·Drift 조회에서 수정 요청 → 실행 Job → 재검증 Job → 원래 위반의 관계와
대기/미해결/해결 상태를 확인한다. UI는 canonical 값을 표시하며 자체 성공 추정·자동 재실행을 하지 않는다.
필요한 최소 read metadata가 부족하면 API/schema/client와 동기화하되 별도 메뉴/대시보드 재설계는 하지 않는다.
현재 runtime 지원 문서는 연결된 active final과 아직 미인수인 전체 흐름·늦은 보고를 구별한다.

<a id="acceptance"></a>
## 인수 기준 — 예정

| ID | 입력·조건 | 합격 / 불합격 | 검증 |
| --- | --- | --- | --- |
| RMV-AC-00 | 현재 live/direct/prepared/일반·비밀·late·검증 경로 조사 | 실제 지원/미지원·전이/한도/소유권을 고정. 직접 주입 시험을 live 성공으로 오인하면 FAIL | source/contract matrix·characterization |
| RMV-AC-01 | 실제 승인·Started 뒤 성공/실패 final, 원자 commit 중 fault | Assignment/Job·remediation·artifact metadata·audit·inbox 함께 commit 또는 rollback. 성공만으로 resolved/저장 전 receipt면 FAIL | Application/SQLite·실제 인증 v2 handler·fault oracle |
| RMV-AC-02 | 중복/변조·receipt 유실·staging/commit/receipt 사이 재시작 | exact bytes/identity로 effect·audit·put1회, commit 후 확인 재생. 현재 resolved 상태 때문에 과거 확인이 막혀도 FAIL | live handler·pending/committed recovery·DB/파일 hash |
| RMV-AC-03 | durable 성공 후 압력/단절/알림 유실/중복 pass | 성공/receipt 보존, 조건 회복 후 같은 대상/version의 verification1개. 기존 correlation 조회는 압력으로 막지 않음 | storage guard·worker·restart·correlation count |
| RMV-AC-04 | verification evidence/final 양 순서·중복·동초 timestamp·불일치·더 새 origin | successful assignments와 post-execution verification Job의 정확한 compliant evidence일 때 원래 drift만 resolve1회. 동초 equality는 허용하며 다른 Job/Task·위반까지 해결하면 FAIL | Application/Store·실제 handler·origin isolation |
| RMV-AC-05 | 승인 거절·실행 전 거절·실패/취소/만료/G2·검증 실패 | 기존 상태 계약 보존, 성공 위조/잘못된 running 잔류/새 verification·자동 재실행 없음 | lifecycle/cancel/G2·restart·marker |
| RMV-AC-06 | 허용된 canceled/G2 late final·다른 terminal·변조/출력 gap | 허용 보고만 terminal/artifact 불변·새 put/검증0·disposition/audit/receipt1회. 그 밖에는 거절/보존 | real canonical transaction·late/secret/output negative |
| RMV-AC-07 | 다른 actor/Agent/policy/version·unsigned/replay·secret body/preview | 승인/서명/nonce·비밀 비저장·preview 요청0·정밀 DTO 유지. raw secret/권한 우회면 FAIL | 기존 auth/signing/secret 회귀·sentinel scan |
| RMV-AC-08 | 이전 row·pending unsupported report·backup epoch·retention·binary rollback | 원문/identity/terminal/nonce 보존·현재 epoch만 cleanup. 데이터 삭제/구 wire fallback/자동 재서명이면 FAIL | previous data/reopen/restore·paired-v2·rollback rehearsal |
| RMV-AC-09 | 새 fixed binary·HTTPS 두 Linux Agent·기존 Admin | 위반→승인→수정→검증→원래 위반 해결과 장애/압력·다른 Agent 무변경 입증, 실제 UI/API·필수 gate·자원 정리 PASS | rootless private file fixture·source/digest·browser·default local gate |

실물 device 고갈·root/service/VM reboot·새 외부 provider·Git push/registry·전체 P-07 출시는 인수에 포함하지 않는다.
계획·구현·합성 fixture·실제 Linux/browser·배포의 결과는 각각 구분한다.
