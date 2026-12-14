# Meerkatia 문구 편집 가이드

홈페이지에서는 무엇을 설치하고 어디서 쓰는지, 저장소 소개에서는 어떤 입력을 받아 무엇을 돌려주는지 설명한다. 블로그 제목에는 실험에서 확인한 변화나 질문을 적는다.

## 제품별 첫 문장

| 제품 | 한국어 | English |
|---|---|---|
| arche | SQL을 수정한 뒤 함께 검토할 컬럼과 파일을 찾습니다. | Trace a SQL edit to downstream columns and files. |
| fons | CSV와 DB 테이블을 SQL 한 문장으로 조인합니다. | Join a CSV and a database table in one query. |
| de arsenal | 배치를 게시하기 전에 기존 데이터와 비교합니다. | Compare a new batch with current data before publishing. |
| guardmeerkat | 앱과 스킬에서 키 노출과 접근 권한 문제를 점검합니다. | Review app code and skills for exposed secrets and access issues. |

웹 메뉴와 글 목록에서는 제품명을 소문자로 쓴다. 설치 명령의 식별자는 그대로 유지한다. 예를 들어 de arsenal의 플러그인 식별자는 `de-arsenal@meerkatia`다. 캐릭터 이름은 지도와 삽화 설명에서 쓴다.

## GitHub About 권장값

| 저장소 | Description | Website |
|---|---|---|
| [arche](https://github.com/Meerkatia/arche) | Trace a SQL change to downstream columns and files. Review source lines in a local report or a GitHub pull request. | https://meerkatia.github.io/projects/arche/ |
| [fons](https://github.com/Meerkatia/fons) | Query files and databases with SQL from one CLI. Give agents read-only access through MCP with per-source policies. | https://meerkatia.github.io/projects/fons/ |
| [de-arsenal](https://github.com/Meerkatia/de-arsenal) | Load data into Parquet, transform it with DuckDB and compare SQL results before publishing a batch. | https://meerkatia.github.io/projects/de-arsenal/ |
| [guardmeerkat](https://github.com/Meerkatia/guardmeerkat) | Review app code and agent skills for exposed secrets and access-control issues. Check the evidence and suggested fixes before release. | https://meerkatia.github.io/projects/guardmeerkat/ |
| [skills](https://github.com/Meerkatia/skills) | Install Meerkatia skills for Claude Code and Codex. Trace SQL changes, query data, run pipelines and review app security. | https://meerkatia.github.io/#install |
| [meerkatia.github.io](https://github.com/Meerkatia/meerkatia.github.io) | Meerkatia guides, sample prompts and reproducible experiments for Claude Code and Codex. | https://meerkatia.github.io/ |

## 게시 전 확인

- 같은 데이터에 질문 8개를 세 번씩 실행했다면 ‘질문 8개, 실행 24회’로 기록한다.
- 두 에이전트의 배포 파일을 비교한 글에는 비교한 파일과 버전을 밝힌다. 정확도는 답변을 실제로 채점한 뒤에 쓴다.
- 예시 대화, 정적 분석, CLI 실행, 에이전트 실행을 구분한다. 재구성한 화면에 실행 시간이나 성공률을 덧붙이지 않는다.
- 마스킹과 보안 점검은 확인한 범위를 명시한다. 검사에 통과한 앱의 안전이나 모든 데이터 소스에 대한 지원을 보증하지 않는다.
- 비용은 무엇을 포함했는지 밝힌다. 가정한 인건비와 청구된 모델 요금을 구분한다.
- 한글과 영어에서 표본, 단위, 조건이 같은지 확인한다. 제목을 바꿔도 기존 주소는 유지한다.
