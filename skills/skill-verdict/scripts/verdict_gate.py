#!/usr/bin/env python3
"""설치 검사의 의심 경고와 skill-verdict 스킬을 이어 주는 훅.

하는 일
- check.py가 의심 결과를 내면, 판정이 필요하다고 Claude에게 알린다.
- 의심 경고를 무시하는 설치(--accept-suspicious)는 판정 전이거나, 판정 뒤 사용자의 새 메시지가 없으면 막는다.
- 둘 다 끝났으면 자동으로 허용하지 않고 사용자에게 승인 창을 띄운다.

인터넷을 쓰거나 다른 프로그램을 실행하지 않는다. ~/.claude/skill-verdict-state 에 진행 상태만 적는다.
"""
import json
import os
import re
import sys
import time

SKILL = "skill-verdict"
STATE_DIR = os.path.join(os.path.expanduser("~"), ".claude", "skill-verdict-state")
KEEP_SECONDS = 7 * 24 * 3600

RUN = re.compile(r"\bcheck\.py[\"']?\s+[\w-]", re.I)
INSTALL = re.compile(r"\bcheck\.py[\"']?\s[^\n;|&]*?\binstall\b|\binstall\s+[\"']?\d{8}-\d{6}-[0-9a-f]{6}\b", re.I)
ACCEPT = re.compile(r"--a(?:c[a-z-]*)?(?![\w-])", re.I)  # argparse는 --a 같은 줄임말도 받는다
WARNED = re.compile(r"의심(?! 0\b)|suspicious", re.I)  # scan 요약의 "의심 0"은 경고가 아니다
ID = re.compile(r"\b\d{8}-\d{6}-[0-9a-f]{4,}\b", re.I)


def is_risky_install(command):
    return bool(INSTALL.search(command) and ACCEPT.search(command))


def install_key(command):
    """어떤 설치인지 구분하는 값. 번호가 없으면 명령의 설치 부분을 그대로 쓴다."""
    found = ID.search(command)
    return found.group().lower() if found else " ".join(command[INSTALL.search(command).start():].split())[:300]


def ids_in(text):
    return [i.lower() for i in ID.findall(text or "")]


def state_path(session):
    return os.path.join(STATE_DIR, re.sub(r"[^\w-]", "_", session or "unknown")[:100] + ".json")


def load(session):
    try:
        with open(state_path(session), encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data.get("verdicts"), list) else {"verdicts": []}
    except (OSError, ValueError, AttributeError):
        return {"verdicts": []}


def save(session, state):
    os.makedirs(STATE_DIR, exist_ok=True)
    now = time.time()
    for name in os.listdir(STATE_DIR):
        old = os.path.join(STATE_DIR, name)
        if name.endswith(".json") and os.path.isfile(old) and now - os.path.getmtime(old) > KEEP_SECONDS:
            os.remove(old)
    path = state_path(session)
    tmp = "%s.%d.tmp" % (path, os.getpid())
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f)
    os.replace(tmp, path)


def decision(kind, reason):
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": kind,
                                   "permissionDecisionReason": reason}}


def before_install(event, command):
    key, prompt = install_key(command), event.get("prompt_id")
    state = load(event.get("session_id"))
    match = next((v for v in reversed(state["verdicts"]) if key in v["ids"]), None)
    if match is None:
        # 번호를 모른 채 한 판정은 그 뒤 처음 시도하는 설치 한 건에만 인정한다.
        match = next((v for v in reversed(state["verdicts"]) if not v["ids"]), None)
        if match:
            match["ids"].append(key)
            save(event.get("session_id"), state)
    if match is None:
        return decision("deny", "의심 경고를 무시하는 설치인데 아직 판정이 없습니다 (%s). 사용자는 이 설치 전에 %s 스킬의 "
                        "판정을 보기로 했습니다. 이 스킬에 번호를 넘겨 판정하고 결과를 사용자에게 보여 주면, "
                        "사용자가 새 메시지로 승인한 뒤에 같은 명령을 실행할 수 있습니다." % (key, SKILL))
    if prompt and match["prompt"] == prompt:
        return decision("deny", "판정은 했지만 사용자가 아직 답하지 않았습니다. 판정 결과를 보여 주고 설치할지 물은 뒤, "
                        "사용자가 새 메시지로 승인하면 실행할 수 있습니다.")
    return decision("ask", "의심 경고를 무시하고 설치합니다 (%s). 판정이 '설치 금지'나 '판단 불가'였다면 거절하세요." % key)


def record_verdict(event, text):
    state = load(event.get("session_id"))
    state["verdicts"] = state["verdicts"][-20:] + [{"ids": ids_in(text), "prompt": event.get("prompt_id")}]
    save(event.get("session_id"), state)


def after_shell(event, command):
    name = event["hook_event_name"]
    if "inspect_skill.py" in command:
        # 판정 중에 실제로 살펴본 폴더의 번호를 그 판정에 묶는다.
        state, found = load(event.get("session_id")), ids_in(command)
        if found and state["verdicts"] and state["verdicts"][-1]["prompt"] == event.get("prompt_id"):
            last = state["verdicts"][-1]
            last["ids"] = sorted(set(last["ids"]) | set(found))
            save(event.get("session_id"), state)
        return None
    where = command + " " + str(event.get("cwd") or "")
    output = json.dumps([event.get("tool_response"), event.get("error")], ensure_ascii=False)
    if "skill-install-check" not in where or not RUN.search(command) or ACCEPT.search(command) or not WARNED.search(output):
        return None
    ids = ids_in(command + " " + output)
    return {"hookSpecificOutput": {"hookEventName": name, "additionalContext":
            "설치 검사 출력에 의심 관련 표시가 있습니다%s. 사용자는 의심 결과가 나오면 묻지 않아도 바로 %s 스킬로 판정을 받도록 "
            "설정해 두었습니다. 결과가 실제로 의심이면 이 번호를 스킬에 넘겨 판정하는 것이 다음 단계이고, 의심 항목이 없다면 "
            "판정은 필요 없습니다. 판정 전에는 --accept-suspicious 설치가 차단됩니다."
            % (" (번호 %s)" % ids[-1] if ids else "", SKILL)}}


def handle(event):
    name, tool = event.get("hook_event_name"), event.get("tool_name")
    data = event.get("tool_input") or {}
    if name == "UserPromptExpansion":
        if str(event.get("command_name", "")).split(":")[-1] == SKILL:
            record_verdict(event, str(event.get("command_args") or ""))
        return None
    if tool == "Skill" and name == "PostToolUse":
        if str(data.get("skill", "")).split(":")[-1] == SKILL:
            record_verdict(event, str(data.get("args") or ""))
        return None
    command = data.get("command") or data.get("input")
    if not isinstance(command, str):
        return None
    if name == "PreToolUse":
        return before_install(event, command) if is_risky_install(command) else None
    if name in ("PostToolUse", "PostToolUseFailure"):
        return after_shell(event, command)
    return None


def main():
    raw = sys.stdin.buffer.read().decode("utf-8", "replace")
    try:
        out = handle(json.loads(raw))
    except Exception as e:  # 훅이 고장 나도 의심 설치가 조용히 지나가지 않게 한다. 다른 명령은 막지 않는다.
        print("skill-verdict 훅 오류: %s" % e.__class__.__name__, file=sys.stderr)
        risky = "PreToolUse" in raw and "check.py" in raw and ACCEPT.search(raw)
        out = decision("ask", "판정 확인 훅에 오류가 났습니다. 판정을 보지 않았다면 거절하세요.") if risky else None
    if out:
        print(json.dumps(out))  # ASCII로만 내보내 Windows 글자 깨짐을 막는다


if __name__ == "__main__":
    main()
