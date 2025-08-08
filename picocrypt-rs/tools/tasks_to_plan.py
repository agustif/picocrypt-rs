#!/usr/bin/env python3
import json, sys, os, re

# Very lightweight TASKS.md -> agent plan converter
# - Parses checkboxes and optional fenced ```sh code blocks as commands
# - Top-level sections become sequential groups; nested items are sequential
# - If no cmd found, generates a shell task that echoes the instruction

def parse_tasks_md(md: str):
    lines = md.splitlines()
    plan = {"id": "from-tasks", "type": "group", "mode": "sequential", "tasks": []}
    i = 0
    current_group = None
    while i < len(lines):
        line = lines[i]
        sec = re.match(r"^#+\s*(.+)$", line)
        if sec:
            title = sec.group(1).strip()
            current_group = {"id": re.sub(r"[^a-zA-Z0-9_-]", "-", title.lower()), "type": "group", "mode": "sequential", "tasks": []}
            plan["tasks"].append(current_group)
            i += 1
            continue
        chk = re.match(r"^-\s*\[(.|\s)\]\s*(.+)$", line)
        if chk:
            text = chk.group(2).strip()
            # Look ahead for fenced code block (```sh ... ```)
            j = i + 1
            cmd = None
            if j < len(lines) and re.match(r"^```(sh|bash)$", lines[j].strip()):
                j += 1
                code = []
                while j < len(lines) and not lines[j].startswith("```"):
                    code.append(lines[j])
                    j += 1
                cmd = "\n".join(code).strip()
                i = j  # will be incremented below
            task = {"id": re.sub(r"[^a-zA-Z0-9_-]", "-", text.lower())[:64], "type": "shell"}
            if cmd:
                task["cmd"] = cmd
            else:
                task["cmd"] = f"echo TODO: {text}"
            if current_group is None:
                plan["tasks"].append(task)
            else:
                current_group["tasks"].append(task)
        i += 1
    return plan

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: tasks_to_plan.py <TASKS.md>", file=sys.stderr)
        sys.exit(2)
    path = sys.argv[1]
    with open(path, "r", encoding="utf-8") as f:
        md = f.read()
    plan = parse_tasks_md(md)
    json.dump(plan, sys.stdout, ensure_ascii=False)
