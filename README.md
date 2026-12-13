# Meerkatia Skills

Official releases · 공식 배포 채널

[Guides](https://meerkatia.github.io/) · [사용 가이드](https://meerkatia.github.io/ko/)

Register once and choose the tools you need. 한 번 등록하고 필요한 도구만 설치하세요.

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
| [Guardmeerkat](https://github.com/Meerkatia/guardmeerkat) | Review an app or a skill · 출시 전 점검 | Python 3, includes skill monitoring hooks |

## Existing installations

Run `claude plugin list` to check your current installation. Keep your existing @kooeric source if already registered. For new installations use Meerkatia/skills. To switch a user-scoped plugin, add Meerkatia/skills, uninstall the old copy with `claude plugin uninstall arche@kooeric`, then run `claude plugin install arche@meerkatia`. Substitute the plugin name as needed.

기존 @kooeric 사용자는 등록 주소를 유지할 수 있습니다. 같은 도구를 두 채널에서 중복 설치하지 마세요. 새 사용자는 Meerkatia/skills로 시작하세요.

Each source is pinned to a reviewed commit. Validate changes with `claude plugin validate .claude-plugin/marketplace.json`.

## Why did sales drop by $17?

One order appeared twice. [Watch the 30-second walkthrough](https://meerkatia.github.io/#demo) or [run the sample](https://github.com/Meerkatia/meerkatia.github.io/tree/main/_demo).

| Map the code | Query the source |
| --- | --- |
| ![Arche maps two source files](https://meerkatia.github.io/assets/launch/demos/arche.gif) | ![Fons finds four rows totaling 176.49](https://meerkatia.github.io/assets/launch/demos/fons.gif) |
| **Remove duplicate IDs** | **Review the code** |
| ![DE Arsenal produces three orders on both runs](https://meerkatia.github.io/assets/launch/demos/de-arsenal.gif) | ![Guardmeerkat reports no static findings in the sample](https://meerkatia.github.io/assets/launch/demos/guardmeerkat.gif) |

These animations summarize a sample run. The static scan does not cover live behavior.
