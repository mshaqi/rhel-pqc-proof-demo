#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Static checks for the demo playbooks (no Ansible needed):
  * YAML parses; every task uses a known module with known arguments and keywords
  * every Jinja expression compiles, and every filter/test it uses exists in ansible-core or this kit
  * custom module arguments match each module's argument_spec
  python3 tests/lint_playbooks.py
"""
import ast
import glob
import os
import re
import sys

import jinja2
import yaml

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

TASK_KEYWORDS = {"name", "register", "when", "loop", "delegate_to", "become", "changed_when", "failed_when", "vars",
                 "args", "block", "rescue", "always", "tags", "ignore_errors", "no_log", "run_once", "environment",
                 "notify", "loop_control", "until", "retries", "delay", "check_mode", "diff", "become_user"}
PLAY_KEYWORDS = {"name", "hosts", "connection", "gather_facts", "become", "vars", "tasks", "pre_tasks", "post_tasks",
                 "roles", "handlers", "serial", "any_errors_fatal", "max_fail_percentage", "vars_files", "tags",
                 "environment", "import_playbook", "ansible.builtin.import_playbook"}
MODULE_ARGS = {
    "ansible.builtin.command": {"cmd", "creates", "removes", "chdir", "argv", "stdin", "strip_empty_ends", "_raw_params"},
    "ansible.builtin.shell": {"cmd", "creates", "removes", "chdir", "executable", "stdin", "_raw_params"},
    "ansible.builtin.copy": {"src", "dest", "content", "mode", "owner", "group", "backup", "remote_src", "force", "validate", "directory_mode"},
    "ansible.builtin.template": {"src", "dest", "mode", "owner", "group", "backup", "validate", "force"},
    "ansible.builtin.fetch": {"src", "dest", "flat", "fail_on_missing", "validate_checksum"},
    "ansible.builtin.file": {"path", "state", "mode", "owner", "group", "recurse", "src", "force"},
    "ansible.builtin.service": {"name", "state", "enabled", "sleep", "pattern", "runlevel", "arguments", "use"},
    "ansible.builtin.wait_for": {"port", "timeout", "host", "delay", "state", "path", "search_regex", "sleep", "connect_timeout"},
    "ansible.builtin.slurp": {"src"},
    "ansible.builtin.stat": {"path", "get_checksum", "follow"},
    "ansible.builtin.dnf": {"name", "state", "enablerepo", "disablerepo", "update_cache"},
    "ansible.builtin.include_role": {"name", "tasks_from", "vars_from", "defaults_from", "public", "apply"},
    "ansible.builtin.include_tasks": {"file", "apply", "_raw_params"},
    "ansible.builtin.debug": {"msg", "var", "verbosity"},
    "ansible.builtin.set_fact": None,  # free keys
    "ansible.builtin.assert": {"that", "fail_msg", "success_msg", "quiet", "msg"},
    "ansible.builtin.meta": {"_raw_params"},
}
CUSTOM = ("pqc_host_scan", "pqc_tls_probe", "pqc_ssh_probe")

# filter and test names available in ansible-core 2.14+ (subset used or likely) + Jinja builtins
ANSIBLE_FILTERS = {"to_json", "to_nice_json", "from_json", "to_yaml", "to_nice_yaml", "from_yaml", "bool", "ternary",
                   "regex_search", "regex_replace", "regex_findall", "b64decode", "b64encode", "flatten", "extract",
                   "unique", "union", "difference", "intersect", "zip", "combine", "dict2items", "items2dict",
                   "basename", "dirname", "quote", "mandatory", "type_debug", "split", "trim", "version_compare"}
ANSIBLE_TESTS = {"version", "version_compare", "regex", "search", "match", "file", "directory", "exists", "link",
                 "abs", "success", "failed", "changed", "skipped", "truthy", "falsy", "subset", "superset", "contains", "any", "all"}

FAILS = []


def fail(msg):
    FAILS.append(msg)
    print("  FAIL " + msg)


def plugin_filters():
    sys.path.insert(0, os.path.join(KIT, "filter_plugins"))
    import pqc
    return set(pqc.FilterModule().filters())


def module_args(name):
    src = open(os.path.join(KIT, "library", name + ".py")).read()
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg == "argument_spec":
            return {k.arg for k in node.value.keywords}
    return set()


def make_env(filters):
    env = jinja2.Environment(extensions=["jinja2.ext.do", "jinja2.ext.loopcontrols"])
    for f in ANSIBLE_FILTERS | filters:
        env.filters.setdefault(f, lambda *a, **k: None)
    for t in ANSIBLE_TESTS:
        env.tests.setdefault(t, lambda *a, **k: True)
    env.globals.update(lookup=lambda *a, **k: "", query=lambda *a, **k: [])
    return env


JINJA_RE = re.compile(r"({{.*?}}|{%.*?%})", re.S)


def check_jinja(env, text, where, bare=False):
    snippets = [text] if bare else ([text] if JINJA_RE.search(text) else [])
    for snippet in snippets:
        src = ("{{ %s }}" % snippet) if bare else snippet
        try:
            ast_ = env.parse(src)
        except jinja2.TemplateSyntaxError as exc:
            fail("%s: Jinja syntax error %s in %r" % (where, exc, src[:160]))
            continue
        for node in ast_.find_all(jinja2.nodes.Filter):
            if node.name not in env.filters:
                fail("%s: unknown filter %s" % (where, node.name))
        for node in ast_.find_all(jinja2.nodes.Test):
            if node.name not in env.tests:
                fail("%s: unknown test %s" % (where, node.name))


def walk_strings(obj, path=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from walk_strings(v, "%s.%s" % (path, k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from walk_strings(v, "%s[%d]" % (path, i))
    elif isinstance(obj, str):
        yield path, obj


def check_task(env, task, where, custom_args):
    if "block" in task:
        for k in task:
            if k not in TASK_KEYWORDS:
                fail("%s: unknown block keyword %s" % (where, k))
        for i, t in enumerate(task["block"]):
            check_task(env, t, "%s.block[%d]" % (where, i), custom_args)
        return
    mods = [k for k in task if k not in TASK_KEYWORDS]
    if len(mods) != 1:
        fail("%s: expected one module, got %s" % (where, mods))
        return
    mod = mods[0]
    if not task.get("name") and mod not in ("ansible.builtin.meta",):
        fail("%s: task has no name" % where)
    args = task[mod]
    if mod in CUSTOM:
        unknown = set(args or {}) - custom_args[mod]
        if unknown:
            fail("%s: %s unknown args %s" % (where, mod, unknown))
    elif mod not in MODULE_ARGS:
        fail("%s: unknown module %s" % (where, mod))
    elif MODULE_ARGS[mod] is not None and isinstance(args, dict):
        unknown = set(args) - MODULE_ARGS[mod]
        if unknown:
            fail("%s: %s unknown args %s" % (where, mod, unknown))
    if mod == "ansible.builtin.include_tasks":
        target = args if isinstance(args, str) else args.get("file")
        if not os.path.isfile(os.path.join(KIT, target)):
            fail("%s: include_tasks file %s missing" % (where, target))
    if "args" in task and set(task["args"]) - {"creates", "removes", "chdir", "executable", "stdin"}:
        fail("%s: unexpected args keys %s" % (where, set(task["args"])))
    for key in ("when", "changed_when", "failed_when"):
        val = task.get(key)
        if isinstance(val, str):
            check_jinja(env, val, "%s.%s" % (where, key), bare=True)
        elif isinstance(val, list):
            for v in val:
                check_jinja(env, v, "%s.%s" % (where, key), bare=True)
    if mod == "ansible.builtin.assert":
        for cond in args.get("that", []):
            check_jinja(env, cond, "%s.assert" % where, bare=True)
    for path, s in walk_strings({k: v for k, v in task.items() if k not in ("when", "changed_when", "failed_when", "name")}):
        check_jinja(env, s, where + path)
    if isinstance(task.get("name"), str):
        check_jinja(env, task["name"], where + ".name")


def main():
    env = make_env(plugin_filters())
    custom_args = {m: module_args(m) for m in CUSTOM}
    files = sorted(glob.glob(os.path.join(KIT, "*.yml"))) + sorted(glob.glob(os.path.join(KIT, "tasks", "*.yml")))
    tasks_total = 0
    for path in files:
        rel = os.path.relpath(path, KIT)
        try:
            doc = yaml.safe_load(open(path))
        except yaml.YAMLError as exc:
            fail("%s: YAML error %s" % (rel, exc))
            continue
        if rel.startswith("tasks/"):
            for i, t in enumerate(doc):
                check_task(env, t, "%s[%d]" % (rel, i), custom_args)
                tasks_total += 1
            continue
        for p_i, play in enumerate(doc):
            where = "%s play%d" % (rel, p_i + 1)
            for k in play:
                if k not in PLAY_KEYWORDS:
                    fail("%s: unknown play keyword %s" % (where, k))
            if "ansible.builtin.import_playbook" in play:
                target = play["ansible.builtin.import_playbook"]
                if not os.path.isfile(os.path.join(KIT, target)):
                    fail("%s: imported playbook %s missing" % (where, target))
                continue
            for path_, s in walk_strings(play.get("vars") or {}):
                check_jinja(env, s, where + ".vars" + path_)
            for i, t in enumerate(play.get("tasks") or []):
                check_task(env, t, "%s task%d (%s)" % (where, i + 1, t.get("name", "?")[:40]), custom_args)
                tasks_total += 1
    gv = yaml.safe_load(open(os.path.join(KIT, "group_vars", "all.yml")))
    for path_, s in walk_strings(gv):
        check_jinja(env, s, "group_vars" + path_)
    for tpl in glob.glob(os.path.join(KIT, "templates", "*.j2")):
        try:
            src = open(tpl).read()
            node = env.parse(src)
            for f in node.find_all(jinja2.nodes.Filter):
                if f.name not in env.filters:
                    fail("%s: unknown filter %s" % (os.path.basename(tpl), f.name))
        except jinja2.TemplateSyntaxError as exc:
            fail("%s: %s" % (os.path.basename(tpl), exc))
    print("checked %d playbook/task files, %d tasks, %d templates, group_vars" % (len(files), tasks_total,
                                                                                  len(glob.glob(os.path.join(KIT, 'templates', '*.j2')))))
    print("LINT %s (%d problem%s)" % ("PASSED" if not FAILS else "FAILED", len(FAILS), "" if len(FAILS) == 1 else "s"))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
