"""PreToolUse hook: 검사하지 않은 AI 스킬이 명령으로 설치되는 것을 막는다.

- 스킬을 바로 설치/업데이트하는 명령 → 막고 skill-install-check 스킬을 쓰게 한다.
- 검사한 사본의 설치, 플러그인 설치, 스킬 폴더로 바로 받기 → 사용자에게 묻는다.
--deny-only: 묻기를 지원하지 않는 도구(Codex)용. 막을 것만 막고 나머지는 그대로 둔다.
명령을 조각으로 나눠 각 조각의 첫머리만 본다. 글 속에 적힌 명령(검색, 커밋 메시지)은 막지 않는다.
"""
import json
import re
import sys

# 조각 앞에 붙을 수 있는 말: sudo, 환경 변수, 반복문, 따옴표 없이 다른 셸에 넘기는 꼴
PREFIX = (r"\s*(?>(?:\w+=\S*|command|exec|nohup|call|do|then|else|elif|if|while|until|!|eval|winpty"
          r"|(?:env|time|nice|wsl)(?:\s+-\S+)*|sudo(?:\s+-[ughp]\s+\S+|\s+-\S+)*|xargs(?:\s+-[nIPLd]\s+\S+|\s+-\S+)*"
          r"|timeout(?:\s+-[ks]\s+\S+|\s+-\S+)*\s+\S+|cmd(?:\.exe)?(?:\s+//?\w+)+"
          r"|(?:pwsh|powershell)(?:\.exe)?(?:\s+-\w+(?:\s+(?:Bypass|RemoteSigned|Unrestricted))?)+)\s+)*")
FLAGS = r"(?:-\S+\s+)*"
RUN_FLAGS = r"(?:(?:-p|-w|--package|--registry|--workspace|--cache|--prefix|--userconfig)[= ](?!-)\S+\s+|-\S+\s+)*"
RUNNER = (r"(?:(?:\S*[\\/])?(?:npx|bunx|pnpx)(?:\.cmd|\.exe)?|pnpm\s+(?:dlx|exec)|yarn\s+dlx|npm\s+(?:exec|x)|bun\s+x)\s+"
          rf"{RUN_FLAGS}")
SKILLS_CLI = r"(?:\S*[/:])?(?:skills|openskills)(?:\.cmd)?(?:[@#]\S+)?"
VERBS = r"(?:add|a|install|i|experimental_install|update|upgrade)(?![\w.-])"
SKILL_DIR = r"\.(?:claude|agents|codex|cursor|gemini|hermes)[\\/]+skills(?![\w-])"
PYTHON = r"\S*(?:python3?|py)(?:\.exe)?\s"
CLONE = r"(?:git(?:\s+-[Cc]\s+\S+|\s+-\S+)*\s+clone|gh\s+repo\s+clone)\b"


def rules(*items):
    return [re.compile(PREFIX + item, re.I) for item in items]


DENY = rules(
    rf"{RUNNER}(?:hyperframes(?:@\S+)?\s+)?{SKILLS_CLI}\s+{FLAGS}{VERBS}",
    rf"(?:\S*node_modules[\\/]\.bin[\\/])?(?:skills|openskills)(?:\.cmd)?\s+{FLAGS}{VERBS}",
    rf"{RUNNER}add-skill(?:@\S+)?\s+\S",
    rf"gh\s+skills?\s+{VERBS}",
    rf"{PYTHON}.*install-skill-from-github\.py",
    rf"(?=.*{SKILL_DIR}){CLONE}",
    rf"(?=.*{SKILL_DIR}){RUNNER}(?:degit|tiged|giget)\b",
)
GO_THERE = re.compile(PREFIX + r"(?:cd|pushd|chdir|sl|Set-Location|Push-Location)\b(?P<to>.*)", re.I)
IN_SKILL_DIR = re.compile(SKILL_DIR, re.I)
CLONE_HERE = re.compile(PREFIX + CLONE, re.I)

INSTALL_CHECKED = re.compile(r".*\sinstall\s+\d{8}-\d{6}-[0-9a-f]{6}\b|.*check\.py\s+install\s+\$", re.I)
PLUGIN = re.compile(PREFIX + r"(?:\S*[\\/])?claude(?:\.exe)?\s+plugins?\s+(?:install|i|update|marketplace\s+(?:add|update))(?![\w.-])", re.I)
DOWNLOAD = re.compile(PREFIX + r"(?:curl|wget|iwr|irm|Invoke-WebRequest|unzip|tar\s+(?:\w*x\w*\s|(?=.*(?:^|\s)(?:-\w*x|--extract)))"
                      r"|7z\s+[ex]|Expand-Archive)", re.I)
ASSIGN = re.compile(r"\s*\$?(\w+)\s?=\s?(\S+)\s*")

DENY_REASON = (
    "검사하지 않은 스킬 설치라서 막았습니다. 다른 명령으로 우회하지 말고 skill-install-check 스킬을 쓰세요: "
    "check.py fetch <출처> 로 받아 검사하고, 결과를 사용자에게 보여 준 뒤, 사용자가 원하면 check.py install 로 설치합니다. "
    "사용자가 검사 없이 설치하기를 원하면 직접 터미널에서 하도록 안내하세요."
)

SHELL = r"\b(?:(?:ba|z|da)?sh|cmd|pwsh|powershell)(?:\.exe)?\b"
TO_SHELL = re.compile(rf"{SHELL}[^;&|]*\s(?:-l?c|-c(?:ommand)?|/[ck])\s+$|\beval\s+$|\b(?:npx|npm|pnpm)\b[^;&|]*\s(?:-c|--call)\s+$", re.I)
HEREDOC = re.compile(r"""^(?P<head>[^\n]*)<<-?[ \t]*(?P<q>['"]?)(?P<tag>\w+)(?P=q)(?P<rest>[^\n]*)\n(?P<body>.*?)^[ \t]*(?P=tag)[ \t]*$""", re.S | re.M)
HERESTRING = re.compile(r"""@(['"])\n.*?\n\1@""", re.S)
# 왼쪽부터 차례로 읽는다: '…', "…", 주석, 역슬래시로 살린 글자
QUOTED = re.compile(r"""'([^']*)'|"((?:[^"\\]|\\.)*)"|(?<![^\s;])\#[^\n]*|\\["']""", re.S)


def pieces(command, depth=0):
    """실제로 실행되는 조각들. 따옴표 안은 한 낱말로 묶고, 셸에 넘기는 것만 풀어서 본다."""
    inner = []

    def heredoc(m):
        if re.search(SHELL + r"[^|;&]*$", m["head"]) or re.search(r"\|\s*(?:sudo\s+)?" + SHELL, m["rest"]):
            inner.append(m["body"])
        return m["head"] + m["rest"]

    def quoted(m):
        text = m[1] if m[1] is not None else m[2]
        if text is None:
            return " "
        if TO_SHELL.search(m.string[max(0, m.start() - 300):m.start()].rsplit("\n", 1)[-1]):
            inner.append(text)
        elif m[1] is None:
            inner.extend(re.findall(r"\$\(([^()]*)\)", text))
        return re.sub(r"[\s;&|(){}`$]", "_", text)

    text = re.sub(r"[\\`]\r?\n", " ", command).replace("\r", "")  # 다음 줄로 이어 쓴 명령
    text = QUOTED.sub(quoted, HERESTRING.sub("_", HEREDOC.sub(heredoc, text)))
    text = re.sub(r"\$\{(\w+)[^{}]*\}", r"$\1", text)
    found = [re.sub(r"\s+", " ", part)[:4000] for part in re.split(r"[;&|\n(){}`]+", text) if part.strip()]
    if depth < 3:
        for part in inner:
            found += pieces(part, depth + 1)
    return found


def ask_reason(piece, in_skill_dir):
    if INSTALL_CHECKED.match(piece):
        if "--accept-suspicious" in piece:
            return "의심이 나온 스킬을 설치하려고 합니다. 대화에서 의심 이유를 읽고 그래도 원할 때만 허락해 주세요."
        return "검사한 스킬을 설치하려고 합니다. 대화에 적힌 판정을 확인하고 허락해 주세요."
    if PLUGIN.match(piece):
        return "플러그인에는 스킬과 자동 실행 규칙이 들어 있을 수 있습니다. 출처를 먼저 검사했는지 확인하고 허락해 주세요."
    if DOWNLOAD.match(piece) and (in_skill_dir or IN_SKILL_DIR.search(piece)):
        return "검사하지 않은 파일을 스킬 폴더로 바로 넣으려고 합니다. 확실할 때만 허락해 주세요."
    return None


def decide(command):
    asked, here, names = None, "", {}
    for piece in pieces(command):
        if "$" in piece:
            piece = re.sub(r"\$(\w+)", lambda m: names.get(m[1], m[0]), piece[:1000])
        assigned = ASSIGN.fullmatch(piece)
        if assigned and len(names) < 20 and len(assigned[2]) < 300:
            names[assigned[1]] = assigned[2]
        moved = GO_THERE.match(piece)
        if moved:
            to = moved["to"].strip()
            here = "" if ".." in to else to if re.match(r"[~/$]|\w:", to) else f"{here}/{to}"[-600:]
        in_skill_dir = bool(IN_SKILL_DIR.search(here))
        if any(rule.match(piece) for rule in DENY) or (in_skill_dir and CLONE_HERE.match(piece)):
            return "deny", DENY_REASON
        asked = asked or ask_reason(piece, in_skill_dir)
    return ("ask", asked) if asked else None


def main():
    data = json.loads(sys.stdin.buffer.read().decode("utf-8-sig") or "{}")
    tool_input = data.get("tool_input") or {}
    command = tool_input.get("command") or tool_input.get("input")
    found = decide(command) if isinstance(command, str) else None
    if found and (found[0] == "deny" or "--deny-only" not in sys.argv):
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": found[0],
            "permissionDecisionReason": found[1],
        }}))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit(0)  # 규칙이 고장 나도 다른 작업은 막지 않는다
