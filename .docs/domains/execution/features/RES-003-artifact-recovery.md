# RES-003 — 일반 Runbook 산출물 보고 복구

상태: **일반 Runbook 범위 구현·인수 완료, 미배포**. 계획 기준일: 2026-10-30.
사용자 결정은 [D-019](../../../decisions/decisions.md#d-019), 단계는
[P-07 단위A](../../../plans/plan.md#p-07), 개발 순서는 [보관 실행 계획](../../../../.tasks/phase016/plan.md)이 소유한다.
이 문서는 RES-003 전체 중 일반 Runbook의 산출물 보고 경계만 상세화한다.

## 목표와 적용 프로필

서명·대상·승인을 검증한 persistent Agent가 일반 템플릿 Runbook을 실행할 때,
실행 전에 결과를 담을 한도를 검증하고 실행 intent를 durable commit한다.
산출물·출력·최종 결과 중 journal에 commit된 보고는 Controller 수신 전 연결이 끊겨도
같은 identity와 bytes로 재전송한다. 결과 저장 전 중단은 성공으로 복원하지 않는다.

- 단일 Controller, SQLite, Linux persistent WebSocket Agent를 대상으로 한다.
- 직접 생성 및 public catalog 생성의 일반 Runbook을 포함한다. 기존 target snapshot·승인·서명을 유지한다.
- 보고 프로필은 `rendered_template` 산출물을 만드는 기존 `file.template` 실행 경로다.
  일부 step만 일반 템플릿이어도 Runbook 전체에 `SecretRef`가 있으면 기존 비밀 Runbook 정책을 따른다.
- remediation 후속 작업, Drift 실행 복구, direct one-shot/heartbeat-once, Postgres runtime,
  S3/별도 spool·새 primitive·secret backend는 이 단위에서 확장하지 않는다.
- 재전송은 보고 전달이다. host effect의 exactly-once, 모든 실행 출력 byte의 복원,
  ACK 뒤 지워진 보고의 과거 backup 복원 또는 실행 중단 뒤 자동 원복을 보장하지 않는다.

## 계획 수립 당시 기준선과 변경 경계

계획 수립 당시 일반 산출물 Runbook은 `run_signed_runbook_task_queue_with_preparer`에서
산출물 없는 실행의 admission 경로를 우회하고, 출력과 최종 보고를 ephemeral queue로 보냈다.
당시 `send_ephemeral_artifact_final_result_report`는 v2 형식을 만들지만 Agent journal에는 저장하지 않았다.
따라서 **v2 보고 형식 사용과 재시작 후 재전송 가능은 다른 조건**이다.

Controller에는 body 검증·immutable artifact put·SQLite metadata/Job/Assignment/inbox commit·
signed receipt·pending final recovery 기반이 있다. 새 저장소를 만들지 않고 이 경로와
기존 Agent journal/worker를 연결하는 범위다. 기준선의 late-terminal 예외는 일반 body-bearing 산출물을
수용하지 않았으므로 아래의 제한된 무효과 처리 계약을 함께 요구한다.

현재 미배포 구현은 전체 bounded final 계획·stable artifact ID·known non-final count/byte floor와
durable admission/start를 연결하고, output/final의 exact journal replay와 canonical late disposition을 구현했다.
한도·wire/API·schema·권한은 늘리지 않았다. 자동 경계 시험, 실제 Linux 복구와
catalog/API/Admin 및 소유 자원 정리의 범위 한정 인수를 통과했다. 실제 실행·판정 증거는
[보관 작업 기록](../../../../.tasks/phase016/task-list.md)이 소유하며, 다른 RES-003 경로와 전체 출시는 별도다.

현재 수치의 소유자는 [storage 계약](../../../../docs/storage.md)과
[v2 report codec](../../../../crates/fleet-protocol/src/delivery_v2.rs)이다.
단일 보고 body 4 MiB, Agent journal 4,096 reports/64 MiB, final reserve 4 reports/4 MiB,
worker 단일 request 8 MiB가 현재 기준이다. 이 수치를 늘려 인수를 통과시키지 않는다.
final reserve는 JSON body만의 예산이 아니므로 key/digest/metadata accounting까지 포함한다.

## 실행 전 준비와 영구 기록

1. bootstrap에서 받은 immutable settings와 signed document로 실제 실행 프로필을 분류한다.
   identity/target/expiry/nonce/approval 검증을 대체하지 않는다.
2. host 파일 변경 전에 산출물 step identity와 stable artifact ID를 할당하고, bounded rendering 및
   serialization으로 전체 final 보고·accounting의 한도 충족을 증명한다. 파일별 합계만 확인하거나
   무제한 렌더링 뒤 크기를 검사하는 방식은 불합격이다.
3. 한도를 넘거나 journal admission/start-intent commit이 실패하면 host effect를 시작하지 않는다.
   nonce가 이미 소비됐다면 재사용하지 않는다. 전체 Runbook의 사전 검증 실패가 앞 step의 파일 변경 뒤에 발견되면 불합격이다.
4. 기존 journal transaction/worker owner로 admission → start intent → lifecycle/output → final+completion을 기록한다.
   outbound queue 성공을 journal commit으로 취급하지 않는다. output sequence/count와 final summary는 기존 exact-prefix 규칙을 지킨다.
5. final identity·artifact ID·checksum·body는 한 번 결정한 값만 재사용한다. 재연결 시 파일을 다시 읽거나
   렌더링·primitive 실행·새 artifact ID 발급으로 보고를 재구성하지 않는다.

물리 disk-full은 논리 quota 예약과 다르다. host effect 뒤 저장에 실패하면 성공을 위조하거나
다른 보고를 지우지 않는다. 남은 start intent와 committed output prefix로 결과 불명을 보고한다.
bounded failure/disposition은 원 body·destination·secret을 Product/Field log에 포함하지 않는다.

## 수신·중복·늦은 보고

정상 active Assignment에서는 authenticated owner·canonical task·body/size/checksum·output prefix를
검증하고, artifact body와 metadata/terminal/inbox의 기존 commit 경계를 따른다.
같은 key/body의 재전송은 같은 논리 결과로 수렴하고, 다른 body는 conflict다.
artifact put 뒤 DB transaction 실패는 같은 identity로 복구하며, 실패/중복 때문에 새 파일 ID·metadata·audit를 계속 생성하지 않는다.

이미 완료된 결과와 보고 identity가 일치하는 duplicate는 기존 receipt 재발급 규칙을 쓴다.
새로운 late 보고에는 다음 제한을 둔다.

- canonical 일반 Runbook의 `failed/execution_outcome_unknown` 또는 **이미 dispatch된 작업의 취소**에 한해
  기존 `LateDispositionCommitted` 패턴을 확장한다. terminal status/reason·기존 artifact metadata/body는 바꾸지 않는다.
- 이 경우 늦은 산출물을 새 공개 artifact로 등록하거나 다운로드 가능한 파일로 put하지 않는다.
  검증된 보고를 처리했다는 tombstone/digest·redacted audit를 원자 commit한 뒤 현재 epoch의 signed `stored` receipt를 발행한다.
  `stored`는 durable disposition이며 실행 성공이나 늦은 body의 보관 증명이 아니다. 수신 원 body는 commit 후 제거한다.
- 분류·기본 body 검증은 artifact filesystem put 전에 하며, transaction 안에서 terminal guard를 다시 확인한다.
  active 검사 뒤 취소/G2와 경합해도 status 변경이나 미참조 파일 생성으로 우회하지 않는다.
- undispatched 취소, 다른 terminal reason, remediation/Drift/잘못된 owner·key·digest·body에는 이 예외를 적용하지 않는다.
  명시적 거절은 Agent가 보고를 보존하는 기존 계약을 유지하며 자동 삭제·재실행·성공 ACK로 숨기지 않는다.
- Agent는 exact pending report·현재 namespace/epoch·서명 trust가 일치하는 `stored` receipt 뒤에만 해당 보고를 정리한다.
  final ACK가 다른 미확인 output을 지우면 불합격이다.

이 제한은 사용자가 확정한 종료 상태 유지 원칙을 기존 signed-disposition 경계에 구체화한 것이다.
실행 검증에서 이보다 넓은 terminal/재실행/데이터 공개 정책이 필요하면 구현 전에 별도 결정한다.

## 비밀·호환성·데이터 보존

- Controller는 수신자의 self-declared flag가 아니라 저장된 canonical Runbook으로 secret 경계를 판정한다.
  `SecretRef`가 있는 Runbook의 rendered body와 일반 primitive stdout/stderr는 저장하지 않는다.
  optional body는 빈 bytes도 거절하며, journal/inbox/artifact/log에 fixture secret sentinel이 없어야 한다.
- wire v2·전체 작업 서명·현재 JSON 필드를 유지한다. 구버전 wire fallback이나 자동 재서명을 추가하지 않는다.
- 기존 Agent schema v5와 Controller schema를 유지하는 구현을 우선한다. 새 영구 필드가 실제로 필요하면
  해당 local/Controller migration을 구분하고, previous fixture·repeatability·row 보존·rollback을 같은 단위에 포함한다.
  새 public wire/API나 데이터 공개 정책이 필요하면 계획의 범위를 임의 확장하지 않는다.
- restore 후 아직 남아 있는 exact pending 보고는 현재 epoch에서 재검증한다.
  이미 ACK 정리한 보고를 오래된 Controller backup에서 되살릴 수 있다고 쓰지 않는다.
- Agent journal의 기존 owner-only 경로·0600 DB·private directory를 유지한다. at-rest encryption이나 평문 입력의 비밀 자동 탐지를 추가한 것으로 간주하지 않는다.
- TTL/purge/nonce compaction, committed inbox/receipt의 전체 상한, offline 최대 기간은 RES-004/D-009의 후속 결정이다.

<a id="acceptance"></a>
## 인수 계약 — 모두 예정 검증

| ID | 입력·행동 | 합격 / 불합격 | 예정 검증 |
| --- | --- | --- | --- |
| ART-AC-00 | 현재 일반/비밀/산출물 없음/preview·check/일회성/Drift/remediation 경로와 input hash 고정 | 지원 프로필과 제외 프로필을 실제 source/test로 구별. 기존 미지원 경로를 지원 완료로 표시하면 FAIL | source·contract matrix, 기존 characterization |
| ART-AC-01 | encoded/accounted byte 경계 직전·동일·초과, 여러 step 합계, count/quota/worker 거절, admission disk failure | 기존 한도 내만 admission/start 성공; 초과/사전 실패면 host 파일 변경0. 논리 quota와 실제 disk 부족을 구별 | bounded encoder·fake port·실제 SQLite transaction/파일 hash |
| ART-AC-02 | 정상 실행→output/final commit→journal 재오픈 | stable report/artifact IDs·exact bytes/checksum·output count 유지; final과 completion 원자성 | journal/Application/CLI tests와 독립 expected bytes |
| ART-AC-03 | final journal commit 직후 첫 전송/Controller inbox 전에 단절 또는 Agent 종료, 재접속 | 유효 active Assignment에 같은 보고 재전송·다운로드 digest 일치·host marker1회. 새 primitive 실행/ID/보고 재구성이면 FAIL | owned process barrier + journal/inbox/API 독립 대조 |
| ART-AC-04 | Controller artifact put/DB commit/receipt 사이 중단, audit fault·lost ACK·동일/상이 body 재전송 | 같은 identity로 복구, metadata/terminal/audit 중복0, conflict가 기존 body를 덮어쓰지 않음 | Store contract·Controller recovery·fault injection·파일/DB checksum |
| ART-AC-05 | 파일 적용 뒤 final commit 전 Agent 종료 또는 저장 실패, 실행 owner가 살아 있는 reconnect | 저장 전 결과는 unknown, 자동 재실행0. 살아 있는 실행을 중단 복구로 오인하지 않음 | start-intent/prefix·marker·owner lifecycle 시험 |
| ART-AC-06 | valid late G2/dispatched cancel 및 invalid/다른 terminal/remediation 경합 | 기존 terminal/artifact 불변, late artifact put0; 허용 disposition만 원자 tombstone+signed receipt. 나머지 거절·보존 | Application/Store guard·receipt·race tests |
| ART-AC-07 | secret 포함/빈 optional body/위조 secret 분류, dryRun·checkMode | 기존 body 비저장·preview provider 요청0 유지. raw fixture secret이나 actor/승인 우회가 있으면 FAIL | 기존 secret 회귀 + journal/inbox/artifact/log sentinel scan |
| ART-AC-08 | 이전 schema·동일 migration 재실행·pending reports·backup/epoch·오래된 receipt | 기존 bytes/identity/row 보존, 현재 epoch 검증, rollback 가능. ACK 뒤 삭제된 보고의 복원·v1 fallback 주장이면 FAIL | migration/restore/paired-v2/receipt contract tests |
| ART-AC-09 | 새 Linux binary·HTTPS·Agent2개에 일반 직접/catalog Runbook과 격리 장애 시나리오 실행 | source/version/target/digest·API/기존 Admin 산출물 조회·marker/receipt 정리 일치, 필수 실제 사례 PASS. fake API만으로 대체하거나 미실행을 PASS로 표시하면 FAIL | 기존 TEST_SERVER의 소유 임시 경로·process, local full gate, 실행 증거와 최종 자원 감사 |

규모·성능 SLA나 전원 차단 내구성 수치는 추가하지 않는다. 실제 Linux/API/브라우저,
합성 fixture, 자동 local gate와 원격 Actions/배포의 결과를 각각 보고한다.
이 문서와 계획 작성만으로 ART-AC 인수 또는 RES-003 전체/P-07 출시를 완료 처리하지 않는다.
