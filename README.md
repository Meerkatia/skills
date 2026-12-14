# Meerkatia skills for Claude Code and Codex

[arche](https://meerkatia.github.io/projects/arche/) traces SQL changes. [fons](https://meerkatia.github.io/projects/fons/) queries files and databases. [de arsenal](https://meerkatia.github.io/projects/de-arsenal/) runs data pipelines. [guardmeerkat](https://meerkatia.github.io/projects/guardmeerkat/) reviews app code and skills for security issues.

[Sample prompts](https://meerkatia.github.io/#playground) · [한국어 사용 예시](https://meerkatia.github.io/ko/#playground)

Choose your agent below. Run the first line once, then run the install line for each skill you want.

사용 중인 에이전트의 첫 줄로 마켓플레이스를 등록하세요. 나머지 네 줄 중 설치할 스킬의 명령만 실행하면 됩니다.

## Codex CLI

```sh
codex plugin marketplace add Meerkatia/skills
codex plugin add arche@meerkatia
codex plugin add fons@meerkatia
codex plugin add de-arsenal@meerkatia
codex plugin add guardmeerkat@meerkatia
```

Check with `codex plugin list`, then start a new session. Try `$arche Map this repository and cite the entry points.`
설치 후 새 세션에서 `$arche 이 저장소의 진입점과 관련 파일을 근거와 함께 설명해 줘`로 시작하세요.

These are skill-only plugins. DE Arsenal uses its portable workflow and Guardmeerkat runs on request. The CLI dependencies below are installed separately.
Codex에서는 DE Arsenal 통합 스킬을 사용합니다. Guardmeerkat의 Claude 전용 자동 훅은 등록되지 않습니다. 외부 CLI는 별도로 설치하세요.

## Claude Code

```sh
claude plugin marketplace add Meerkatia/skills
claude plugin install arche@meerkatia
claude plugin install fons@meerkatia
claude plugin install de-arsenal@meerkatia
claude plugin install guardmeerkat@meerkatia

```

| Tool | Start here | Requirements |
| --- | --- | --- |
| [arche](https://github.com/Meerkatia/arche) | Map a codebase · 코드 구조 분석 | Python 3.9+ |
| [fons](https://github.com/Meerkatia/fons#install) | Query files and databases · 데이터 조회 | fons CLI |
| [DE Arsenal](https://github.com/Meerkatia/de-arsenal#install) | Run and check a pipeline · 파이프라인 검증 | Python 3.11+, arsenal CLI |
| [Guardmeerkat](https://github.com/Meerkatia/guardmeerkat) | Review an app or a skill · 출시 전 점검 | Python 3, monitoring hooks on Claude Code |

## Existing Claude installations

Run `claude plugin list` to check your current installation. Keep your existing @kooeric source if already registered. For new installations use Meerkatia/skills. To switch a user-scoped plugin, add Meerkatia/skills, uninstall the old copy with `claude plugin uninstall arche@kooeric`, then run `claude plugin install arche@meerkatia`. Substitute the plugin name as needed.

기존 @kooeric 사용자는 등록 주소를 유지할 수 있습니다. 같은 도구를 두 채널에서 중복 설치하지 마세요. 새 사용자는 Meerkatia/skills로 시작하세요.

Each source is pinned to a reviewed commit. Validate changes with `claude plugin validate .claude-plugin/marketplace.json`.

## Why did sales drop by $17?

One order appeared twice. [Watch the 30-second walkthrough](https://meerkatia.github.io/#demo) or [run the sample](https://github.com/Meerkatia/meerkatia.github.io/tree/main/_demo).

| Map the code | Query the source |
| --- | --- |
| ![arche maps two source files](https://meerkatia.github.io/assets/terminal/arche.gif) | ![fons finds four rows totaling 176.49](https://meerkatia.github.io/assets/terminal/fons.gif) |
| **Remove duplicate IDs** | **Review the code** |
| ![DE Arsenal produces three orders on both runs](https://meerkatia.github.io/assets/terminal/de-arsenal.gif) | ![Guardmeerkat reports NO-GO: VITE_STRIPE_SECRET_KEY in dashboard.js ships to the browser](https://meerkatia.github.io/assets/terminal/guardmeerkat.gif) |

These GIFs replay Bash sessions with sample data. [Claude Code installation](https://meerkatia.github.io/assets/terminal/claude.gif) · [Codex installation](https://meerkatia.github.io/assets/terminal/codex.gif) · [Raw recordings](https://github.com/Meerkatia/meerkatia.github.io/tree/main/assets/terminal). The static scan does not cover live behavior.

## Maintaining the two catalogs

Claude Code reads `.claude-plugin/marketplace.json`. Codex reads `.agents/plugins/marketplace.json` and installs local packages under `plugins/`. Each package includes its original license and a SOURCE.json with the upstream commit and path.

Update the Claude pins first. With Python 3.9+ and local clones of the four upstream repositories containing those commits, regenerate the Codex files and review the diff. Make upstream changes in the original repositories.

```sh
python3 scripts/sync_codex.py /path/to/clones
python3 scripts/sync_codex.py /path/to/clones --check
bash scripts/test_codex.sh
claude plugin validate .claude-plugin/marketplace.json
```

Run `bash scripts/check_catalog.sh` with Git, jq and Python to fetch the pinned public commits into a temporary directory and compare plugin metadata, files and executable bits. Pin updates are reviewed changes. The check never advances a version automatically.
