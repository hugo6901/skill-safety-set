#!/usr/bin/env python3
"""~/.claude/settings.json에 verdict_gate.py 훅을 추가하거나 뺀다. 기존 훅과 설정은 바꾸지 않는다.

  py -I setup_hook.py             무엇이 추가되는지 보여 주기만 한다
  py -I setup_hook.py --apply     백업을 만든 뒤 추가한다
  py -I setup_hook.py --remove [--apply]
"""
import argparse
import json
import os
import shutil
import sys
import time

GATE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "verdict_gate.py")
SETTINGS = os.path.join(os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(os.path.expanduser("~"), ".claude"), "settings.json")
SHELLS = ("Bash|PowerShell|Monitor|mcp__terminal__run_in_terminal|mcp__desktop-commander__start_process"
          "|mcp__desktop-commander__interact_with_process|mcp__Windows-MCP__PowerShell")
WANTED = (("PreToolUse", SHELLS), ("PostToolUse", SHELLS + "|Skill"), ("PostToolUseFailure", SHELLS),
          ("UserPromptExpansion", "skill-verdict"))


def is_ours(hook):
    parts = [str(hook.get("command", ""))] + [str(a) for a in hook.get("args") or []] if isinstance(hook, dict) else []
    return any("verdict_gate.py" in p for p in parts)


def without_ours(hooks):
    """우리 훅만 빼고 나머지는 순서까지 그대로 둔다."""
    result = {}
    for event, groups in hooks.items():
        kept = []
        for group in groups:
            inner = group.get("hooks") if isinstance(group, dict) else None
            if isinstance(inner, list) and any(is_ours(h) for h in inner):
                rest = [h for h in inner if not is_ours(h)]
                if rest:
                    kept.append({**group, "hooks": rest})
            else:
                kept.append(group)
        if kept or not groups:
            result[event] = kept
    return result


def stop(message):
    print("중단: %s\n아무것도 바꾸지 않았습니다." % message)
    sys.exit(1)


def main():
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description="판정 훅 연결 (--apply가 없으면 미리보기만)")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--remove", action="store_true")
    args = ap.parse_args()

    path, original = os.path.realpath(SETTINGS), None
    settings = {}
    if os.path.exists(path):
        try:
            with open(path, "rb") as f:
                original = f.read()
            settings = json.loads(original.decode("utf-8-sig"))
        except (OSError, ValueError) as e:
            stop("설정 파일을 읽을 수 없습니다 (%s): %s" % (e.__class__.__name__, path))
    hooks = settings.get("hooks", {}) if isinstance(settings, dict) else None
    if not isinstance(hooks, dict) or not all(isinstance(g, list) for g in hooks.values()):
        stop("설정 파일의 구조가 예상과 다릅니다: " + path)
    if settings.get("disableAllHooks"):
        print("주의: disableAllHooks가 켜져 있어 모든 훅이 실행되지 않습니다.")

    new = without_ours(hooks)
    if not args.remove:
        runner = "py" if os.name == "nt" and shutil.which("py") else sys.executable
        hook = {"type": "command", "command": runner, "args": ["-I", GATE], "timeout": 20}
        for event, matcher in WANTED:
            new.setdefault(event, []).append({"matcher": matcher, "hooks": [hook]})
    updated = {**settings, "hooks": new}
    if not new:
        updated.pop("hooks")

    print("설정 파일: " + path)
    count = sum(len(g.get("hooks") or []) for groups in without_ours(hooks).values() for g in groups if isinstance(g, dict))
    print("그대로 두는 기존 훅: %d개" % count)
    if updated == settings:
        print("이미 원하는 상태입니다. 바꿀 것이 없습니다.")
        return
    if args.remove:
        print("판정 훅을 뺍니다.")
    else:
        print("추가할 훅 (모두 같은 프로그램): %s -I %s" % (hook["command"], GATE))
        for event, matcher in WANTED:
            print("  - %s [%s]" % (event, matcher))
    if not args.apply:
        print("미리보기입니다. 실제로 바꾸려면 --apply를 붙이세요.")
        return

    os.makedirs(os.path.dirname(path), exist_ok=True)
    if original is not None:
        backup = path + time.strftime(".bak-%Y%m%d-%H%M%S")
        with open(backup, "xb") as f:
            f.write(original)
        print("백업: " + backup)
    tmp = path + ".skill-verdict.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(updated, f, ensure_ascii=False, indent=2)
        f.write("\n")
    with open(tmp, encoding="utf-8") as f:
        if json.load(f) != updated:
            os.remove(tmp)
            stop("저장한 내용이 맞지 않습니다")
    os.replace(tmp, path)
    print("완료했습니다. Claude Code에서 /hooks로 확인하세요.")


if __name__ == "__main__":
    main()
