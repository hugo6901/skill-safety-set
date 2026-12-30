#!/usr/bin/env python3
"""skill-safety-set을 Claude Code에 설치한다. (Python 3.11+, 표준 라이브러리만, 인터넷을 쓰지 않음)

  py -I install.py                       무엇이 바뀌는지 보여 주기만 한다
  py -I install.py --apply               설치하고 훅을 연결한 뒤 가짜 입력으로 시험한다
  py -I install.py --apply --replace     내용이 다른 기존 파일을 보관하고 바꾼다
  py -I install.py --remove [--apply]    연결한 훅만 뺀다 (파일은 남긴다)

맥과 리눅스는 py 대신 python3를 쓴다.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

SRC = Path(__file__).resolve().parent
BASE = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
SETTINGS = BASE / "settings.json"
ITEMS = ("skills/skill-install-check", "skills/skill-verdict", "hooks/skill_install_guard.py")
GUARD = BASE / "hooks" / "skill_install_guard.py"
SETUP = BASE / "skills" / "skill-verdict" / "scripts" / "setup_hook.py"
GATE = SETUP.with_name("verdict_gate.py")
TOOLS = ("Bash|PowerShell|Monitor|mcp__terminal__run_in_terminal|mcp__desktop-commander__start_process"
         "|mcp__desktop-commander__interact_with_process|mcp__Windows-MCP__PowerShell")


def stop(message):
    print(f"중단: {message}")
    sys.exit(1)


def content(path):
    """폴더나 파일의 내용. 줄바꿈 차이와 파이썬 임시 파일은 무시한다."""
    files = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    return {p.relative_to(path).as_posix(): p.read_bytes().replace(b"\r\n", b"\n") for p in files}


def read_settings():
    if not SETTINGS.exists():
        return {}
    try:
        data = json.loads(SETTINGS.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as error:
        stop(f"설정 파일을 읽을 수 없습니다 ({type(error).__name__}): {SETTINGS}")
    hooks = data.get("hooks", {}) if isinstance(data, dict) else None
    if not isinstance(hooks, dict) or not all(isinstance(g, list) for g in hooks.values()):
        stop(f"설정 파일의 구조가 예상과 다릅니다: {SETTINGS}")
    return data


def is_guard(hook):
    return isinstance(hook, dict) and "skill_install_guard.py" in json.dumps([hook.get("command"), hook.get("args")])


def has_guard(settings):
    groups = settings.get("hooks", {}).get("PreToolUse", [])
    return any(is_guard(h) for g in groups if isinstance(g, dict) for h in g.get("hooks") or [])


def write_settings(settings):
    SETTINGS.parent.mkdir(parents=True, exist_ok=True)
    target = SETTINGS.resolve()
    if target.exists():
        backup = target.with_name(target.name + time.strftime(".bak-skill-safety-%Y%m%d-%H%M%S"))
        shutil.copy2(target, backup)
        print(f"설정 백업: {backup}")
    tmp = target.with_name(target.name + ".skill-safety.tmp")
    tmp.write_text(json.dumps(settings, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, target)


def run_setup(*args):
    done = subprocess.run([sys.executable, "-I", str(SETUP), *args], capture_output=True, text=True, encoding="utf-8")
    if done.returncode:
        stop(f"판정 훅 설정에 실패했습니다.\n{done.stdout}{done.stderr}")


def answer(script, command):
    event = {"hook_event_name": "PreToolUse", "session_id": "install-test", "prompt_id": "test", "tool_name": "Bash",
             "tool_input": {"command": command}}
    done = subprocess.run([*runner(), "-I", str(script)], input=json.dumps(event).encode(), capture_output=True, timeout=30)
    if done.returncode:
        return f"오류 {done.returncode}"
    return json.loads(done.stdout)["hookSpecificOutput"]["permissionDecision"] if done.stdout.strip() else "통과"


def runner():
    return ["py"] if os.name == "nt" and shutil.which("py") else [sys.executable]


def remove(settings, apply):
    print("뺄 것: skill_install_guard.py 훅, verdict_gate.py 훅 (파일과 다른 훅은 그대로 둠)")
    if not apply:
        return
    if has_guard(settings):
        kept = []
        for group in settings["hooks"]["PreToolUse"]:
            hooks = group.get("hooks") if isinstance(group, dict) else None
            if hooks and any(is_guard(h) for h in hooks):
                group = {**group, "hooks": [h for h in hooks if not is_guard(h)]}
                if not group["hooks"]:
                    continue
            kept.append(group)
        settings["hooks"]["PreToolUse"] = kept
        if not kept:
            del settings["hooks"]["PreToolUse"]
        write_settings(settings)
    if SETUP.exists():
        run_setup("--remove", "--apply")
    print("훅을 뺐습니다.")


def main():
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="skill-safety-set 설치 (--apply가 없으면 미리보기만)")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--replace", action="store_true")
    parser.add_argument("--remove", action="store_true")
    args = parser.parse_args()
    if sys.version_info < (3, 11):
        stop(f"Python 3.11 이상이 필요합니다. 지금은 {sys.version.split()[0]}입니다.")

    settings = read_settings()
    print(f"설치할 곳: {BASE}")
    if args.remove:
        remove(settings, args.apply)
    else:
        install(settings, args)
    if not args.apply:
        print("미리보기입니다. 아무것도 바꾸지 않았습니다. 실제로 하려면 --apply를 붙이세요.")


def install(settings, args):
    todo, changed = [], []
    for item in ITEMS:
        src, dst = SRC / item, BASE / item
        if not src.exists():
            stop(f"받은 파일이 빠져 있습니다: {item}")
        if not dst.exists():
            state = "새로 설치"
        elif content(src) == content(dst):
            state = "이미 같음"
        else:
            state = "내용이 다름"
            changed.append(item)
        if state != "이미 같음":
            todo.append(item)
        print(f"  {state}: {item}")
    guard_on = has_guard(settings)
    print("  훅 skill_install_guard.py: " + ("이미 연결됨" if guard_on else "PreToolUse에 추가"))
    print("  훅 verdict_gate.py: PreToolUse, PostToolUse, PostToolUseFailure, UserPromptExpansion에 연결")
    print("  다른 훅과 설정은 바꾸지 않음")
    if changed and not args.replace:
        print("주의: 내용이 다른 기존 파일이 있습니다. 사용자가 허락하면 --replace를 붙이세요. 이전 것은 보관됩니다.")
        if args.apply:
            stop("아무것도 바꾸지 않았습니다.")
    if not args.apply:
        return

    kept = BASE / "skill-safety-backup" / time.strftime("%Y%m%d-%H%M%S")
    for item in todo:
        src, dst = SRC / item, BASE / item
        if dst.exists():
            (kept / item).parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(dst), str(kept / item))
            print(f"이전 것 보관: {kept / item}")
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_dir():
            shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__"))
        else:
            shutil.copy2(src, dst)
        print(f"설치함: {dst}")
    if not guard_on:
        hook = {"type": "command", "command": runner()[0], "args": ["-I", str(GUARD)], "timeout": 10}
        settings.setdefault("hooks", {}).setdefault("PreToolUse", []).append({"matcher": TOOLS, "hooks": [hook]})
        write_settings(settings)
    run_setup("--apply")
    print("훅을 연결했습니다.")

    risky = "py check.py install 20260101-120000-abc123 --to claude --accept-suspicious"
    tests = (("검사하지 않은 스킬 설치", GUARD, "npx skills add someone/example", "deny"),
             ("판정 전 의심 설치", GATE, risky, "deny"),
             ("평범한 명령 (설치 막기 훅)", GUARD, "git status", "통과"),
             ("평범한 명령 (판정 훅)", GATE, "git status", "통과"))
    failed = 0
    for name, script, command, want in tests:  # 명령은 글자로만 넘기고 실행하지 않는다
        got = answer(script, command)
        failed += got != want
        print(f"  시험 {'성공' if got == want else '실패'}: {name} → {got}")
    if failed:
        stop(f"설치는 했지만 시험 {failed}개가 실패했습니다. 훅이 막지 못할 수 있습니다.")
    print("완료했습니다. 새 대화를 열고 /hooks에서 확인하세요.")


if __name__ == "__main__":
    main()
