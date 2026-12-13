# Meerkatia · 브랜드 가이드

**Meerkatia**는 코드와 데이터를 검증하는 개발 도구 제품군이다. 한글로는 미어카티아, 설치 식별자는 소문자 `@meerkatia`를 쓴다. 창작자 표기는 “Created by KooEric”으로 통일한다.

## 로고와 색상

방패 안의 M은 조직을 나타낸다. 조직 아바타는 512×512 avatar.png, 웹 아이콘은 logo.svg, 가로 서명은 wordmark.svg를 쓴다. 여백은 로고 너비의 15% 이상을 확보한다. 원형 마스크에서 방패 끝이 잘리지 않게 한다. 로고를 늘이거나 다른 글자를 추가하지 않는다.

| 역할 | HEX | 적용 |
|---|---|---|
| 양피지 | #FFF8E9 | 배경 |
| 잉크 | #382219 | 제목과 본문 |
| 테라코타 | #943922 | 방패, 링크 |
| 금빛 모래 | #FFE3A8 | 짙은 바탕의 강조 |
| 어두운 갈색 | #30221E | 코드 패널 |

영문 제목은 Liberation Serif Bold, 본문은 Liberation Sans, 한글은 Noto Sans KR, 명령은 고정폭 글꼴을 권장한다. 모바일에서 제목은 두 줄 이내로 줄인다.

## 슬로건

모든 곳(GitHub 설명, README 첫 줄, 홈페이지, 플러그인 설명, 디렉터리 제출 자료)에서 아래 문장을 글자 그대로 쓴다. 첫 문장은 사용자가 겪는 상황이나 질문이고, 둘째 문장에 실제 기능과 검색 키워드를 넣는다. SKILL.md의 description은 슬로건으로 바꾸지 않는다(에이전트가 언제 쓸지 판단하는 문장이다).

| 대상 | English | 한국어 |
|---|---|---|
| Meerkatia | Check what your AI built. Then trust it. | AI가 바꾼 코드와 데이터를, 믿기 전에 확인한다 |
| arche | Change one line of SQL. See what it affects. | SQL 한 줄을 바꾸면, 어디에 영향이 가는지 본다 |
| fons | Query anything. One binary. | 무엇이든 조회한다. 바이너리 하나로 |
| DE Arsenal | Your pipeline failed halfway. Pick up where it stopped. | 중간에 멈춘 파이프라인, 멈춘 곳부터 다시 돈다 |
| Guardmeerkat | Your AI built an app. Is it safe to ship? | AI가 앱을 만들었다. 지금 출시해도 될까? |

도구가 확정하지 않는 것을 약속하지 않는다. arche는 영향 범위를 보여 줄 뿐 오류를 확정하지 않으므로 "breaks"를 쓰지 않는다. Guardmeerkat의 GO는 안전 보증이 아니므로 "safe"는 질문으로만 쓰고 "secure", "안전하게"처럼 단정하지 않는다.

## 캐릭터와 메시지

| 도구 | 미어캣 | 역할 | 한 줄 성격 | 사용자의 첫 질문 |
|---|---|---|---|---|
| arche | 타불라 (Tabula) | 보라색 지도 제작자 | 근거가 된 소스 줄 없이는 지도에 아무것도 그리지 않는다. | 이 숫자를 만드는 파일은 어디인가? |
| fons | 리부스 (Rivus) | 푸른 물병을 든 수도교 기술자 | 원본에서 바로 길어 오고, 비밀번호는 수도교 밖으로 내보내지 않는다. | 원본에는 몇 건이 있는가? |
| DE Arsenal | 파베르 (Faber) | 톱니바퀴를 든 공방장 | 두 번째 실행이 첫 번째와 같아야 일을 끝냈다고 말한다. | 한 번 더 실행해도 같은가? |
| Guardmeerkat | 쿠스토스 (Custos) | 붉은 투구의 파수꾼 | 안전하다고 말하지 않는다. 무엇을 확인했고 무엇을 막았는지 말한다. | 출시 전에 어떤 설정을 확인해야 하나? |

도구 이름 arche와 fons는 문장 첫머리에서도 소문자로 쓴다. 명령어 이름과 같게 하기 위해서다. DE Arsenal과 Guardmeerkat은 대문자로 시작한다.

로마 도시 전경은 제품군 소개에, 캐릭터는 해당 제품에 쓴다. GitHub Social preview는 social 폴더의 이름이 같은 1280×640 PNG를 사용한다. 제품명과 질문은 왼쪽에, 캐릭터는 오른쪽에 둔다. 움직이는 자료에는 정지 화면과 텍스트 요약도 제공한다.

검증한 결과와 검사의 한계를 함께 기록한다. 정적 검사 결과를 안전 보증으로 표현하지 않는다. 재구성한 데모는 녹화본으로 소개하지 않는다. 샘플 데이터만 노출한다.
