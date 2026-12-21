# 결정 기록

확인된 제품·운영 선택과 아직 필요한 결정을 분리한다. 계획의 추천이나 질문 발송만으로
미확정 항목을 확정하지 않는다. 전체 계획: [plan.md](../plans/plan.md).

## 재사용하는 결정

| ID | 질문 / 선택 결과 | 근거와 확인 출처 |
| --- | --- | --- |
| D-001 | 어떤 제품인가? self-hosted OSS Linux 서버 운영 자동화, outbound Agent와 검토·승인·서명·결과·audit 루프 | 사용자 재정의 요청과 이를 바탕으로 재계획하라는 현재 요청, README의 확정 정의 |
| D-002 | 구버전 wire를 호환하는가? 폐기. Controller/Agent paired v2만 지원 | 사용자 ‘구버전 호환 폐기, 다른건 권장안’, 현 AGENTS 7.3. local data migration·backup 안전성은 유지 |
| D-003 | 어떤 구조와 개발법인가? 단일 binary, 계층/port-adapter, Rust domain/application 분리, static ES module Admin, TDD·필요한 Tidy First | 사용자가 제공한 AGENTS 1–3, 7. 새 framework 또는 일괄 runtime 재작성은 채택하지 않음 |
| D-004 | 명칭·라이선스·배포는? `@sponzey/fleet`, 실행/파일명 `fleet`, `.fleet`, `AGPL-3.0-only`, GitHub `sponzey-dev/Fleet`, OIDC Trusted Publishing | 사용자 지정 저장소, manifest/LICENSE, AGENTS 5.5/7.5. push 전 대상 저장소와 활성 계정 권한 확인 |

<a id="d-005"></a>
## D-005 — 전체 우선순위: 확정

- 질문: 남은 결과 신뢰성 장애 검증 → 장시간 결과 화면 → catalog 실행 연결 → 개인 계정/실제 SecretProvider → 부하 검증/측정 최적화 순으로 진행할 것인가?
- 답변: **‘권장 순서로 확정’**. 2026-10-23 이번 `project-planning` 대화의 사용자 응답.
- 이유: 이미 구현된 핵심 루프의 검증과 일상 사용성을 먼저 완성하고, 팀/secret/규모 확장은 별도 경계에서 검증한다.
- 함께 확정: 리팩토링은 관련 기능의 경계별로 수행. HA·Windows·자동 update는 후속 확장으로 분리.
- 영향: [P-01–P-06](../plans/plan.md)을 기본 순서로 사용한다. identity/provider 개별 기술과 신규 수치 SLA까지 확정한 것은 아니다.

<a id="d-011"></a>
## D-011 — 2026-10-23 개발 실행 계획: 당시 확정

- 확인일: 2026-10-23, `개발 계획 수립` 대화의 두 사용자 응답.
- 당시 기록 처리: **‘기존 계획 업데이트’**. 당시 `.tasks/plan.md`를 갱신하고 task001~056 및 phase002~phase010은 이동·초기화하지 않았다.
- 실행 범위: **‘앞 세 영역으로 한정’**. P-01 Linux 장애 검증 → P-02 장시간 결과 관찰 → P-03 catalog 승인·실행 연결.
- 영향: 과거 실행 계획의 Admin/catalog 제외를 이번 범위에서는 교체한다. 기존 신뢰성·보안 결정과 미완료 task056은 유지한다.
- 제외 유지: IAM/실제 SecretProvider/전체 Fleet 성능 검증과 RES-003/004 등 후속 작업을 이번 완료로 선언하지 않는다. D-005의 전체 순서도 변경하지 않는다.
- 근거 상세: [보관 실행 계획의 Current Plan Assessment](../../.tasks/phase011/plan.md#2-current-plan-assessment).
- 당시 추가 조사: catalog 실행 Application 유스케이스는 있지만 HTTP/CLI/Admin 실행 연결은 없다.
  Job/provenance/Assignment 저장 이후 Approval/audit가 별도 호출되므로 전체 생성 원자성도 인수 대상으로 둔다.
  이는 CAT-002 목표의 구체화이지 새로운 제품 기능이나 호환성 폐기 결정이 아니다.
- 현재: 해당 범위는 완료 기록이 있으며 D-012에 따라 phase011로 이동했다. 당시 기준선을 현재 미완료로 재사용하지 않는다.

<a id="d-012"></a>
## D-012 — 개인별 로컬 관리자 계정의 다음 실행 계획: 확정

- 확인일: 2026-10-27. 개발 계획 수립 질문 3개에 대한 사용자 응답.
- 기록 처리: **‘이동 보관 후 다음 계획 작성’**. .tasks root의 78개 파일을 phase011로 내부 이동하고
  기존 phase002–phase010의 9개 폴더를 유지한다. 별도 복사 backup은 아니다.
- 실행 범위: **‘개인별 관리자 계정에 한정’**. 단일 조직의 로그인·역할·접근 회수·감사 기록,
  관련 인증 경계 정리를 포함한다. 실SecretProvider·전체 부하 최적화·project 격리는 후속 계획이다.
- 첫 로그인 경로: **‘Fleet 자체 아이디·비밀번호’**. 외부 OIDC는 이번 범위에 포함하지 않는다.
- 영향: 전체 우선순위 D-005는 유지. P-01–03 완료 증거를 보관하고 P-04를
  [당시 개발 계획](../../.tasks/phase012/plan.md)으로 구체화했다. 이번 답변은 구현·운영 DB 변경·배포 승인이 아니다.
- 당시 미확정: D-006의 session/credential·관리 권한·승인·전환/복구·인증 기술값. 이후 D-013 답변으로 아래와 같이 구체화했다.

<a id="d-006"></a>
## D-006 — 개인 identity: 범위·정책 확정

- D-012로 단일 조직·개인 계정·Fleet 자체 아이디/비밀번호를 확정했다.
- 이후 검토 대화의 D-013으로 기한·관리/자기 권한·회수·자기승인·local 전환/복구·restore 기준을 확정했다.
- KDF·자원 한도 등 기술값은 보안 하한과 격리 측정으로 I-00에서 선택하도록 위임받았다.
  미합의 SLA를 만들거나 보안 하한을 낮추는 권한은 포함하지 않는다.
- 기준은 [IAM-001](../domains/identity/features/IAM-001-local-accounts.md)와
  [POL-01–05](../../.tasks/phase012/plan.md#6-risks-and-decisions)에 반영했다. 정책 확정과 후속 기능 인수는 구분하며 현재 source/기능표·완료 기록을 따른다.

<a id="d-013"></a>
## D-013 — 개인 계정 검토의 인증·권한·전환 정책: 확정

- 확인일: 2026-10-27. 개발 계획 검토의 세 질문에 사용자 모두 권장안으로 답변.
- 기한: 웹 session 고정 8시간(자동 조회로 연장 없음, 별도 idle expiry 없음), 개인 CLI/API token 30일,
  일회성 설정/reset 코드 15분. 기존 URL secret 금지에 따라 비밀값 없는 안내와 POST/TTY 코드 입력 방식 사용.
- 권한: 계정 생성·타인 reset·role 변경·차단은 owner만. 모든 활성 사용자는 본인 password/PAT 관리.
  기존 admin 업무 권한·자기승인 허용 유지. 계정 차단·role/password 변경은 해당 사람의 모든 session/PAT를 회수하고
  미사용 설정/reset 코드도 재사용하지 못하게 한다. 기존 Agent 작업은 계속한다.
- 전환/복구: server-local 명령으로 첫 owner 준비 후 공용 token 종료, 마지막 owner 제거 금지.
  접근 복구도 local 명령만. backup restore는 계정·backup 내 작업 이력·Agent identity를 보존하고
  사람의 기존 session/PAT/미사용 코드만 무효화한다. 기존 Agent delivery epoch 계약은 변경하지 않는다.
- 기술값: KDF 비용·동시 처리 한도 등은 보안 하한과 격리 측정으로 I-00에서 선택한다.
  전체 Fleet SLA 추가·운영 시스템 변경·구현/배포 승인이 아니다.
- 구현 구체화: 회수보다 먼저 commit된 Job/승인은 보존한다. 이후의 mutation/발급 commit은 최신
  계정·권한·credential revision을 검증하고 거절한다. 전환·restore는 실패/rollback 보존 시험을 갖춘다.
- 영향: 개발 계획 전체 phase·IAM-AC-01–04, 전체 계획 P-04·기능 지도·문서 지도를 동기화한다.
  결정 당시 기능은 미구현이었다. 이후의 부분 구현과 남은 인수는 현재 기능표와 source/test로 확인하며,
  이 정책 확정 자체를 구현·제품 인수 완료로 해석하지 않는다.

<a id="d-007"></a>
## D-007 — 첫 실제 SecretProvider: 확정

- 확인일:2026-10-28. 다음 개발 계획 수립의 사용자 답변.
- backend/범위: **OpenBao KV v2부터 연결**, 승인된 Runbook의 file.template만 우선한다.
  private Git·S3·동적 DB credential·전체 부하 최적화는 후속이다.
- 조회/권한: **Agent 직접 조회·작업별 단기 인증**. Agent별 제한된 AppRole·정확 reference mapping/읽기 ACL을 사용하고
  Controller와 Git에는 참조만 남긴다. Controller 대리 조회·raw secret 중계는 제외한다.
- bootstrap: Agent 전용 비밀 파일은 시작할 때만 읽는다. AppRole 단기 token은 작업 준비 중 메모리에서만 사용한다.
  접속 실패/만료 때 조회를 중단한다. token 정리/유한 TTL과 KV 값 버전은 별개로 검증한다.
- 교체: 값은 다음 새 실행부터 반영하고 접속정보는 명시적 Agent 재시작으로 교체한다.
  이미 적용한 파일의 자동 원복/재적용·작업 재실행·KV의 동적 lease 갱신은 포함하지 않는다.
  후속 D-015에서 preview 접근0과 적용 전 token 회수 실패의 중단을 확정했다.
- 기준: [SEC-002](../domains/security/features/SEC-002-openbao-kv-v2.md).
  구체 limits·설정명·안전한 파일 구현·정확 시험 환경은 S-00에서 보안 하한·검증 기준 아래 고정한다.
  중요한 정책/범위를 바꾸는 예외는 별도 결정한다.

<a id="d-014"></a>
## D-014 — OpenBao 실행 계획과 기록 처리: 확정

- 확인일:2026-10-28. 사용자 답변: **이동 보관 후 다음 계획 작성**.
- 완료된 개인 계정 root 파일41개(plan/state/task-list/진행 문서)를 .tasks/phase012로 내부 이동했다.
  기존 phase002–phase011의10개 폴더와 소스를 유지했으며 별도 복사 backup이 아니다.
- 다음 실행 범위는 D-007의 OpenBao KV v2·Agent 직접 조회·준비별 단기 인증이다.
  필요한 민감 data/file·실행 admission/metadata 보고 경계 보강을 포함하고 전체 provider/보고/성능 재작성은 제외한다.
- 영향: P-05·SEC-002·당시 [개발 계획](../../.tasks/phase013/plan.md)·기능/문서 지도를 동기화한다.
  계획 확정은 코드 구현·운영 환경 변경·서비스 설치/중단·credential 발급·배포 승인이 아니다.

<a id="d-015"></a>
## D-015 — OpenBao 계획 검토의 미리보기·회수 실패 정책: 확정

- 확인일:2026-10-28. 계획 검토의 두 질문에 사용자 모두 권장안으로 답변.
- **미리보기·검사에서는 비밀 조회 없음**: signed dryRun/checkMode도 AppRole/비밀 read/revoke 요청0이다.
  Agent에 시작 시 주입된 mapping과 참조 형식을 검사하고 secret template는 원문 없는 symbolic plan으로 skip한다.
  값의 존재/읽기 권한은 실제 실행에서 확인한다. 기존 checkMode 저위험 검사는 유지한다.
  로컬 fleet apply는 기존 validation-only에 따라 provider 설정/credential도 읽지 않고 문법만 검사한다.
- **회수 실패 시 파일 적용 중단**: 조회 완료 후 host 적용 전에 작업용 token의 bounded revoke-self 성공을 확인한다.
  실패/응답 불명/기한 초과는 준비 실패·파일 변경0이다. 원격 token은 TTL까지 남을 수 있음을 표시하고 회수를 가장하지 않는다.
  성공적으로 회수한 ready snapshot은 재인증 없이 사용하며 이미 적용한 파일을 소급 취소하지 않는다.
- 영향: [P-05](../plans/plan.md#p-05), [SEC-002](../domains/security/features/SEC-002-openbao-kv-v2.md),
  당시 [계획](../../.tasks/phase013/plan.md)의 X-04/06·S-00/01/02/03/04·완료 기준을 동기화한다.
  기존 OpenBao/Agent/AppRole 범위와 단일 조직 계정·wire 정책은 바꾸지 않는다. 구현/시험 실행 승인은 아니다.

<a id="d-016"></a>
## D-016 — 전체 작업 서명과 이전 형식 거절: 확정

- 2026-10-29 사용자 답변: 전체 작업 서명 보강 포함.
- Command·DriftCheck·Runbook의 Job/task ID, 대상, 발급·만료 시각, nonce, 종류와 실제 실행 입력 전체를 하나의 구분 가능한 canonical preimage로 서명하고 Agent가 실제 수신 입력과 대조한다.
- 기존 wire v2 필드와 paired cutover 정책은 유지한다. 이전 signing profile의 대기 작업은 원래 행과 서명을 보존한 채 안전하게 거절하며 자동 재서명·재실행·fallback을 하지 않는다.
- Domain은 순수 canonical 규칙, Application은 서명 생성, Agent 수신 경계는 대조/검증을 소유한다. TLS·승인·nonce·durable admission 검증을 대체하지 않는다.
- 영향: SEC-002, protocol/security/storage 계약과 [OpenBao 보관 계획](../../.tasks/phase013/plan.md)의 S-03·0008. 실제 provider 및 복구 인수는 계속 필수다.

<a id="d-017"></a>
## D-017 — Fleet 부하 검증·측정 병목 개선 실행 범위: 확정

- 확인일: 2026-10-29. 개발 계획 수립의 두 사용자 답변.
- 기록 처리: **‘이동 보관 후 다음 계획 작성’**. 완료된 OpenBao root 계획·state·task-list·진행 문서21개를 `.tasks/phase013/`으로 내부 이동하고 기존 phase002–phase012의11개 폴더와 소스를 유지한다. 별도 복사 backup이 아니다.
- 범위: **‘측정부터 병목 1개 개선까지’**. 단일 Controller·SQLite·Linux의 재현 가능한 부하시험 도구, 기준선·대표 부하·장시간 측정, 확인된 병목1개의 작은 개선/동일 조건 재검증.
- 확정 절차: 안전한 실험 profile·환경/자원 예산부터 고정하고 기준선을 확보한다. 성능 합격 수치 D-008은 기준선 후 최적화 전에 사용자와 확인한다. 추천 workload나 현재 구현 상수를 SLA/지원 규모로 채택하지 않는다.
- 제외: Admin 기존 타입 오류·미지원 보고/복구·보존 정책·HA·운영 Postgres 등은 P-07/P-08에 남긴다. D-005의 전체 순서와 보안/상태/보고/데이터 불변 조건을 유지한다.
- 영향: P-06·QUA-001·ARC-001과 [당시 개발 계획](../../.tasks/phase014/plan.md), 문서 지도/완료 보관 링크를 동기화했다. 당시 계획 확정은 코드 구현·부하 실행·운영 서비스/VM 변경·credential 발급·commit/publish 승인이 아니었다.

<a id="d-008"></a>
## D-008 — 측정 기반 성능 인수 조건: 확정

- 확인일: 2026-10-29. 사용자는 **권장 대표·장시간 조건**, **권장 개선·회귀 기준**을 각각 확정했다.
- 실험: 단일 Linux VM(2vCPU·약4GB), SQLite, HTTPS, 실제 Agent **process16개**. 물리 서버16대나 대외 지원 규모/SLA를 뜻하지 않는다.
- 대표:200Jobs/800Assignments, 최대 동시Job4·fanout4, 할당당4KiB·한Agent active1,3회. 기준선은 SHA `4576fd485c62cf181046b49a199b07af28408502ac37eb5eedd29de55f4606bd`로 보존하며 자동 교체하지 않는다.
- 장시간: 같은16Agent에15초마다4Jobs, 총164Jobs/656Assignments·최소600초. 조회worker2개는 응답 후1초 휴식, 각601회. warmup은 측정 수에서 별도 분리한다.
- 주지표: 각 반복의 Job완료 **관찰** p95의 중앙값을 최소20% 개선. 기준8.310594585초의80%인6.648475668초 이하이며, 개선 후 최악 반복도 기존 최선7.924691075초보다 엄격히 빨라야 한다. 관찰에는 생성·승인·polling 비용이 포함되며 순수 dispatch/명령 실행 시간으로 부르지 않는다.
- 회귀/정확성: 각API p95는 원래 기준선의 최악 반복보다10% 초과 악화 금지, 합계 RSS≤1.5GiB, 정상 오류·중복 실행·출력 누락0. 기존 자원 중단 한도·보안·durability/receipt 조건을 유지한다.
- 판정: [고정 정책](../../scripts/fleet_load/profiles/accepted-D008.json)과 [품질 기준](../architecture/quality-targets.md). 이후 시험 도구 보완으로 새 비교쌍을 측정해도 원래 수치 상한을 완화하지 않는다. before/after의 도구·profile·환경은 정확히 같아야 하며, 병목 변경은 하나로 한정한다.

<a id="d-018"></a>
## D-018 — Web Admin 타입 안정화 실행 범위와 기록 보관: 확정

- 확인일:2026-10-30. 개발 계획 수립의 두 사용자 답변.
- 범위: **‘Web Admin 타입 안정화부터’**. 현재 화면·기능·API를 유지하고 실제 strict TypeScript 진단을0건으로 만들며 로컬·CI·출시 전 검사에 연결한다.
- 기록 처리: **‘이동 보관 후 새 계획 작성’**. 완료된 P-06 root 계획·state·task-list·진행 문서18개를 `.tasks/phase014/`로 내부 이동했다. 기존 phase002–phase013의12개 폴더와 소스는 유지한다. 별도 복사 backup이 아니다.
- 제약: 기존 전체 검사 대상·strict/checkJs/noEmit을 유지한다. API surface 검사만 통과하거나 대상 제외·오류 억제로0건을 만들 수 없다. 정적 ES module 구조와 인증·상태·취소·승인 계약을 보존한다.
- 전체 순서: P-07의 독립 선행 단위T / UI-002로 수행한다. 결과 복구의 미지원 경로·보존 정책·전체 운영/출시 인수는 단위A/B/C에 남기며 D-009는 해당 단위와 출시 지원 판정 전에 결정한다.
- 영향: [보관 실행 계획](../../.tasks/phase015/plan.md), [P-07](../plans/plan.md#p-07), [품질 계약](../architecture/quality-targets.md#ui-002)과 현재/완료 기록의 진입점을 동기화한다.
  계획 확정은 코드 구현·환경 변경·서비스 조작·commit/push/tag/publish·원격 workflow 실행 승인이 아니다.

<a id="d-019"></a>
## D-019 — 일반 Runbook 산출물 보고 복구와 UI-002 기록 보관: 확정

- 확인일:2026-10-30. 세 사용자 답변: **이동 보관 후 다음 계획 작성**, **일반 Runbook 결과 복구부터**, **기존 한도·종료 상태·비밀 경계 유지**.
- 기록: 완료된 UI-002 plan·검토·state·task-list·task0001–0017의21개 파일을 `.tasks/phase015/`로 내부 이동했다.
  기존 phase002–phase014의13개 폴더와 소스를 유지했다. 별도 복사가 아니며 상대 링크만 원래 대상으로 보정했다.
- 범위: 단일 Controller·SQLite·Linux persistent Agent의 일반 `file.template` Runbook 결과 복구.
  직접/catalog Job의 산출물·출력·최종 보고를 기존 journal/receipt에 연결하고, 자동 작업 재실행은 하지 않는다.
  Drift 실행 복구·direct one-shot·remediation 후속·Postgres runtime·보존/자동삭제는 후속이다.
- 한도·중단: 기존 저장·전송 한도에서 전체 사전 검증하고 초과/사전 admission 실패면 host 변경0.
  final이 저장되기 전 중단은 unknown이며 기존 취소·timeout·G2 terminal을 늦은 성공으로 덮지 않는다.
- 비밀: canonical Runbook 전체에 SecretRef가 있으면 기존 body-free 정책을 유지한다. 새 public report 경로로 secret body를 우회 저장하지 않는다.
- 세부 계약: 사용자가 늦은 산출물/receipt의 구체화를 현재 코드 대조에 맡겼다. 기존 LateDispositionCommitted 패턴을 따라
  valid 일반 Runbook G2/dispatched cancel만 terminal/artifact 불변·새 late artifact put/공개0의 durable disposition으로 한정한다.
  exact tombstone/digest·audit commit 뒤 stored receipt를 발행하며 실행 성공/late body 보관을 뜻하지 않는다.
  invalid/다른 terminal/remediation은 기존 거절·Agent 보존을 유지한다. 상세 [RES-003 계약](../domains/execution/features/RES-003-artifact-recovery.md)을 따른다.
- 영향: [P-07 A-1](../plans/plan.md#p-07), [보관 개발 계획](../../.tasks/phase016/plan.md), 기능/문서 지도와 현재/보관 링크를 동기화한다.
  D-009는 이 경로만 부분 확정이다. RES-004·다른 미지원 복구 경로·전체 출시 지원 판단은 남는다.
- 계획 작성은 구현/시험 VM 접속·서비스 설치/중단·강제 종료·credential 발급·Git/배포 실행 승인이 아니다.

<a id="d-020"></a>
## D-020 — 저장소 관찰·용량 부족 시 새 실행 보호와 완료 기록 보관: 확정

- 확인일: 2026-11-02. 세 사용자 답변: **이동 보관 후 새 계획 작성**, **저장소 사용량·용량 부족 대응**, **권장 동작·측정 방식으로 확정**.
- 기록: 완료된 일반 Runbook 산출물 복구 plan·state·task-list·task0001–0018의21개 파일을
  `.tasks/phase016/`으로 내부 이동했다. 기존 phase002–phase015의14개 폴더와 소스를 유지했다.
  별도 복사가 아니며 보관 문서2개의 상대 링크14개만 원래 대상으로 보정했다.
- 범위: 단일 Controller·SQLite·Linux persistent Agent의 실제 Fleet 저장 경로별 사용량·가용 공간·증가량,
  경고/차단 표시와 새 작업 접수·dispatch·첫 실행의 보호. [RES-004 첫 단위](../domains/execution/features/RES-004-storage-pressure.md)와 [보관 개발 계획](../../.tasks/phase017/plan.md)을 따른다.
- 정책: 부족하거나 가용 공간을 측정할 수 없으면 새 접수·새 실행만 막는다. 진행 중 작업·결과 재전송·취소·정확한 저장 확인 정리는
  이 보호 장치로 막지 않는다. 실제 저장 실패를 성공으로 표시하거나 압력을 이유로 보고·nonce·receipt·audit를 삭제하지 않는다.
- 회복: 대기 작업은 공간 회복 후에도 기존 승인·서명·대상·기한 검사를 통과한 첫 실행만 가능하다.
  이미 거절되거나 종료된 작업을 자동 재실행하지 않는다. 공간 관찰은 write 성공이나 공간 예약 보장이 아니다.
- 측정: 경고/차단 임계값·주기·freshness와 자원 예산은 S-00의 격리 측정으로 구현 전에 확정한다.
  수치화되지 않은 전체 Fleet 성능 SLA를 추가하지 않는다. 부분 사용량 집계와 가용 공간 측정 실패는 구분한다.
- 순서/제외: P-07 B-1로 한정하며 전체 순서를 바꾸지 않는다. 새 자동 삭제·TTL/purge·nonce compaction·안전한 replay cutoff,
  다른 미지원 실행 복구·전체 출시 인수·LLM 연동은 후속이다. D-009의 장기 보존과 지원 판정은 계속 부분 미확정이다.
- 이번 확정은 계획 작성이다. 구현/시험 환경 작업·credential 발급·서비스 중단·Git/tag/publish를 실행하지 않는다.

<a id="d-021"></a>
## D-021 — 정책 수정 결과·재검증 연결과 B-1 기록 보관: 확정

- 확인일: 2026-11-04. 사용자 답변: **이동 보관 후 새 계획 작성**, **정책 수정·재검증 연결**,
  **종료 상태 보존·저장 확인만**.
- 기록: 완료된 저장소 대응 plan/state/task-list/진행33개의36파일을 `.tasks/phase017/`로 내부 이동했다.
  기존 phase002–phase016의15개 폴더와 소스를 보존했다. 별도 복사 백업이 아니다.
  보관 문서3개의 링크10개는 원래 대상으로 보정했으며 기존 backtick destination 오탈자1개도 실재 증거로 연결했다.
- 범위: P-07 A-2, 단일 Controller·SQLite·Linux persistent Agent의 승인된 remediation Runbook.
  실제 v2 final과 수정 요청 상태를 함께 확정하고 durable 성공에서 verification 하나를 생성한다.
  successful verification assignment와 해당 Job/Task에 정확히 연결된 compliant evidence가 일치할 때 원래 drift만 해결한다. 초 단위 저장 timestamp의 동초 equality를 허용한다.
- 장애: 단절·Controller 재시작·중복 보고·공간 부족·취소를 포함한다. 기존 Runbook/secret/output 한도,
  승인·서명·nonce·대상·기한을 유지하며 수정/검증을 자동 재실행하지 않는다.
- 늦은 보고: 실제 dispatched canceled 또는 failed/execution_outcome_unknown에 한정해 기존 종료 상태·산출물을
  유지하고 새 검증을 만들지 않는다. 올바른 owner/body/canonical profile/output/size를 확인한 report만
  무효과 audit/disposition을 commit한 뒤 signed stored receipt로 정리한다. 다른 terminal·미전송 취소·변조·비밀 body·
  출력 누락은 계속 거절한다. 이 확인은 성공 판정이나 실행 권한이 아니다.
- 경계: Drift 실행 자체의 복구 확대·direct one-shot·Postgres runtime·자동 삭제/TTL·HA·전체 출시는 후속이다.
  D-009는 이 A-2의 목표/late 정책만 추가 확정이며 나머지 지원/장기 보존 결정은 유지한다.
- 영향: [A-2 명세](../domains/execution/features/RES-003-remediation-verification.md), P-07·기능 지도·문서 지도와
  [A-2 개발 계획](../../.tasks/phase018/plan.md)을 연결한다. 현재 live v2 후속은 구현 전이며 기존 runtime 지원을 완료로 바꾸지 않는다.
- 이번 확정은 계획 작성이다. 실행 task/코드·시험 환경·credential·서비스/root/VM·Git/tag/publish를 수행하지 않는다.

<a id="d-022"></a>
## D-022 — Linux 테스트 서버 우선과 A-2 기록 보관

- 2026-11-22 사용자 결정. P-07의 다음 완료 관문은 격리 Linux 테스트 서버 인수다.
- 완료된 A-2 계획·상태·태스크 문서 17개를 [phase018](../../.tasks/phase018/task-list.md)로 이동 보관했다.
- [Linux 인수 계획](../../.tasks/phase019/plan.md)에 HTTPS/systemd 설치, 두 Agent와 관리 화면, 재부팅,
  이전 데이터 업그레이드·복원 및 정리 기준을 연결했다. 사용자는 TEST_SERVER 재부팅을 허용했다. 독립 콘솔·스냅샷 확인 요청에도 진행하라고 답해, 외부 복구 수단 미확인을 이번 시험의 예외로 기록했다.

<a id="pending-decisions"></a>
## 해당 단계 전에 결정할 항목

| ID / 상태 | 결정 질문과 현재 권장 검토안 | 영향 / 답을 받을 시점 |
| --- | --- | --- |
| D-006 / 확정 | local 계정·단일 조직, D-013 기한/권한/회수·자기승인·전환/복구 확정 | I-00은 기술 contract·격리 측정의 선택 단계. IAM-002 project 격리는 후속 별도 |
| D-007 / 확정 | OpenBao KV v2·Agent 직접 조회·AppRole/준비별 단기 token·bootstrap 전용 파일·실패 중단/다음 Job 값 반영 | SEC-002/S-00에서 구체 contract·격리 한도/환경 고정. private Git·S3·동적 credential 제외 |
| D-008 / 확정 | [측정 환경·대표/장시간·20%개선/10%회귀/RSS·정확성](#d-008) | 2026-10-29 두 사용자 답변. 해당 실험 인수이며 최대 지원 규모/SLA가 아님 |
| D-009 / 부분 확정·잔여 미확정 | D-019 A-1·D-020 B-1은 범위 한정 인수 완료. D-021로 remediation 실제 결과·재검증 A-2와 canceled/G2 late 무효과 확인을 선택했다. 다른 복구와 장기 보존/cutoff의 출시 경계는 남는다 | A-2는 D-021/상세 명세를 따른다. Drift 실행 복구·one-shot·PG·장기 보존/전체 P-07은 별도 결정하며 임의 purge/TTL·자동 재실행 금지 |
| D-010 / 미확정 | 목표 출시일·버전, 유상 지원/edition, 추가 플랫폼·외부 연동의 실제 사용자 요구와 예산은? | 날짜·가격·구매·외부배포를 약속하기 전. 현 계획은 기능 순서이며 납기/상업 계약 아님 |

답변이 필요한 단계에 도달하면 대안·위험·검증·rollback을 짧게 제시해 결정한다.
P-04의 로컬 계정 기능 인수는 D-006/D-013의 확정 정책을 따른다. 현재 증거는 task 목록이 소유한다.
P-05의 D-007은 확정했다. 구현은 S-00의 구체 contract·격리 시험 조건부터 진행하며 이미 확정한 계정 정책을 다시 선택하지 않는다.
실제 root 설치·중단·재부팅은 대상과 영향 확인 및 현재 task의 명시 승인 조건을 따른다.
