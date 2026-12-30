# skill-safety-set

AI 스킬을 설치하기 전에 검사하고, 의심이 나오면 판정을 받기 전까지 설치를 막아 주는 Claude Code용 도구 묶음입니다.

## 설치하기

Claude Code에 아래 한 줄을 붙여넣으세요.

```text
https://github.com/hugo6901/skill-safety-set 설치해줘
```

Claude가 파일을 읽고 바뀔 내용을 보여 준 뒤, 설치해도 되는지 한 번 물어봅니다.
Claude Code와 Python 3.11 이상이 필요합니다. 윈도우에서 시험했고, 맥과 리눅스에서는 아직 시험하지 못했습니다.

## 들어 있는 것

| 이름 | 하는 일 |
|---|---|
| `skills/skill-install-check` | 스킬을 실행하지 않고 받아서 악성 흔적을 검사 |
| `skills/skill-verdict` | 의심 결과를 쉬운 말로 설명하고 설치해도 되는지 판정 |
| `hooks/skill_install_guard.py` | 검사하지 않은 스킬 설치 명령을 차단 |
| `install.py` | 위 파일을 `~/.claude`에 복사하고 훅을 연결 |

설치한 뒤 "이 스킬 깔아 줘"라고 하면 검사 → 판정 → 승인 순서로 진행됩니다.

## AI가 설치할 때의 순서

사용자가 이 저장소를 설치해 달라고 했을 때 따르는 절차입니다.

1. 저장소를 새 빈 임시 폴더에 받습니다. `~/.claude` 안에는 직접 받지 않습니다.
   `git clone --depth 1 https://github.com/hugo6901/skill-safety-set "<임시 폴더>/skill-safety-set"`
2. 실행하기 전에 파일을 모두 읽고, 하는 일과 위험한 점을 사용자에게 쉬운 말로 알립니다.
3. 미리보기를 실행합니다. 아무것도 바꾸지 않습니다. 맥과 리눅스는 `py` 대신 `python3`를 씁니다.
   `py -I "<임시 폴더>/skill-safety-set/install.py"`
4. 미리보기 결과를 보여 주고 설치해도 되는지 묻습니다. **사용자가 승인하기 전에는 다음으로 넘어가지 않습니다.**
   "내용이 다름"이 있으면 기존 파일을 바꿔도 되는지도 묻고, 허락했을 때만 `--replace`를 붙입니다.
5. 승인을 받으면 설치합니다. 훅 연결과 시험까지 한 번에 진행됩니다.
   `py -I "<임시 폴더>/skill-safety-set/install.py" --apply`
6. 설치한 위치, 시험 결과, 백업 위치를 알리고, 새 대화를 열어 `/hooks`에서 확인하라고 안내합니다.

`중단:`이 나오면 우회하지 말고 이유를 그대로 알립니다.

## 바뀌는 것

- `~/.claude/skills`에 스킬 2개, `~/.claude/hooks`에 파일 1개가 추가됩니다.
- `~/.claude/settings.json`에 훅이 추가됩니다. 먼저 백업하며, 기존 훅과 설정은 그대로 둡니다.
- 설치 프로그램은 인터넷을 쓰지 않습니다. 검사 스킬은 쓸 때 검사할 스킬과 JFrog의 악성 스킬 목록을 내려받습니다.

## 되돌리기

받은 폴더에서 아래 명령을 실행하면 이 도구의 훅만 빠집니다.

```text
py -I install.py --remove --apply
```

그다음 `~/.claude/skills/skill-install-check`, `~/.claude/skills/skill-verdict`, `~/.claude/hooks/skill_install_guard.py`를 지우면 됩니다.

## 알아 둘 것

- 알려진 흔적만 찾습니다. "흔적 없음"은 안전 보장이 아닙니다.
- 판정 훅은 판정을 받았는지만 확인하고 내용은 모릅니다. "설치 금지"나 "판단 불가"가 나오면 승인 창에서 직접 거절하세요.
- 훅은 Claude Code가 실행하는 명령만 막습니다. 터미널에 직접 입력한 명령은 막지 못합니다.
- 이 저장소를 `skill-install-check`로 검사하면 "의심" 5건이 나옵니다. 위험한 명령을 찾는 도구라서 검색 패턴과 주의 문구에 그 글자가 들어 있기 때문입니다. 아래 줄을 직접 읽어 확인할 수 있고, 다른 곳에서 의심이 나오면 설치하지 마세요.
  - `skills/skill-install-check/SKILL.md` 23번 줄: 속이는 말을 따르지 말라는 주의 문구
  - `skills/skill-install-check/scripts/check.py` 78, 84, 89번 줄: 검색 패턴
  - `skills/skill-verdict/scripts/inspect_skill.py` 42번 줄: 검색 패턴

## 라이선스

[MIT](LICENSE)
