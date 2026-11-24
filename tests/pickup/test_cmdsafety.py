# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Root-run commands must not be editable by a non-root user (decisions 0012, 0021, 0043).
FakeRunner-scripted; nothing touches a real host."""

from __future__ import annotations

import pytest

from autohotfix.pickup.cmdsafety import check_root_argvs, check_root_cmd
from autohotfix.target.runner import FakeRunner, Result, TargetUnreachable


def ok(out: str = "", rc: int = 0) -> Result:
    return Result(rc, out.encode(), b"")


def stat_argv(*paths: str) -> list[str]:
    return ["stat", "-L", "-c", "%u %a %n", "--", *paths]


def readlink_argv(p: str) -> list[str]:
    return ["readlink", "-f", "--", p]


def lines(*rows: tuple[int, str, str]) -> str:
    return "".join(f"{u} {m} {n}\n" for u, m, n in rows)


APACHECTL = "/usr/sbin/apachectl"
GOOD = lines((0, "755", APACHECTL), (0, "755", "/usr/sbin"), (0, "755", "/usr"), (0, "755", "/"))
GOOD_PATHS = (APACHECTL, "/usr/sbin", "/usr", "/")


def run(script, argv0=APACHECTL):
    r = FakeRunner(script)
    res = check_root_cmd(r, argv0)
    r.assert_done()
    return res


def test_root_owned_command_with_safe_parents_is_safe():
    """decision 0012: root owns the file and every parent, none group/other-writable."""
    script = [
        (stat_argv(*GOOD_PATHS), None, ok(GOOD)),
        (readlink_argv(APACHECTL), None, ok(APACHECTL + "\n")),
    ]
    assert run(script) is None


def test_app_owned_script_is_unsafe_and_names_the_path():
    """Review Focus 1: appowner can edit a script root runs."""
    p = "/srv/exampleapp/bin/reload"
    paths = (p, "/srv/exampleapp/bin", "/srv/exampleapp", "/srv", "/")
    out = lines(
        (1001, "755", p), (1001, "755", paths[1]), (1001, "755", paths[2]),
        (0, "755", "/srv"), (0, "755", "/"),
    )  # fmt: skip
    script = [(stat_argv(*paths), None, ok(out))]
    why = run(script, p)
    assert why == f"{p} is writable by a non-root user; it runs as root"


def test_root_owned_file_in_a_group_writable_directory_is_unsafe():
    """decision 0012: a 775 parent lets a group member replace the file."""
    out = GOOD.replace("0 755 /usr/sbin\n", "0 775 /usr/sbin\n")
    script = [(stat_argv(*GOOD_PATHS), None, ok(out))]
    assert run(script) == "/usr/sbin is writable by a non-root user; it runs as root"


def test_other_writable_bit_is_unsafe_and_modes_are_octal():
    """`%a` is octal: 0o602 has the other-write bit, 0o644 does not."""
    out = GOOD.replace("0 755 /usr\n", "0 602 /usr\n")
    script = [(stat_argv(*GOOD_PATHS), None, ok(out))]
    assert run(script) == "/usr is writable by a non-root user; it runs as root"
    out = GOOD.replace("0 755 /usr\n", "0 644 /usr\n")
    script = [
        (stat_argv(*GOOD_PATHS), None, ok(out)),
        (readlink_argv(APACHECTL), None, ok(APACHECTL + "\n")),
    ]
    assert run(script) is None


def test_relative_command_is_resolved_with_command_v_and_checked_there():
    """decision 0043: argv0 is its own argv element in the `command -v` call."""
    script = [
        (["sh", "-c", 'command -v "$1"', "sh", "apachectl"], None, ok(APACHECTL + "\n")),
        (stat_argv(*GOOD_PATHS), None, ok(GOOD)),
        (readlink_argv(APACHECTL), None, ok(APACHECTL + "\n")),
    ]
    assert run(script, "apachectl") is None


def test_relative_command_not_found_or_non_absolute_answer():
    """decision 0021: nothing to check is a refusal, not a pass."""
    for out, rc in (("", 1), ("\n", 0), ("alias apachectl=x\n", 0)):
        script = [(["sh", "-c", 'command -v "$1"', "sh", "apachectl"], None, ok(out, rc))]
        assert run(script, "apachectl") == "apachectl not found on host"


def test_symlink_into_a_user_owned_tree_is_unsafe():
    """Controller ruling: the canonical chain is checked too."""
    link = "/usr/local/sbin/reload"
    real = "/srv/otherapp/bin/reload"
    given = lines((0, "755", link), (0, "755", "/usr/local/sbin"), (0, "755", "/usr/local"),
                  (0, "755", "/usr"), (0, "755", "/"))  # fmt: skip
    canon = lines((1001, "755", real), (1001, "755", "/srv/otherapp/bin"),
                  (1001, "755", "/srv/otherapp"), (0, "755", "/srv"), (0, "755", "/"))  # fmt: skip
    script = [
        (stat_argv(link, "/usr/local/sbin", "/usr/local", "/usr", "/"), None, ok(given)),
        (readlink_argv(link), None, ok(real + "\n")),
        (stat_argv(real, "/srv/otherapp/bin", "/srv/otherapp", "/srv", "/"), None, ok(canon)),
    ]
    assert run(script, link) == f"{real} is writable by a non-root user; it runs as root"


def test_swappable_symlink_in_a_writable_parent_is_unsafe():
    """Controller ruling: a writable parent of the path as given lets a user swap the link."""
    link = "/srv/tools/reload"
    given = lines((0, "755", link), (0, "777", "/srv/tools"), (0, "755", "/srv"), (0, "755", "/"))
    script = [
        (stat_argv(link, "/srv/tools", "/srv", "/"), None, ok(given)),
    ]  # fmt: skip
    assert run(script, link) == "/srv/tools is writable by a non-root user; it runs as root"


def test_stat_failure_cannot_check():
    """decision 0021: a failed stat is could-not-run."""
    script = [(stat_argv(*GOOD_PATHS), None, ok("", rc=1))]
    why = run(script)
    assert why is not None and why.startswith("cannot check /usr/sbin/apachectl")


def test_unreachable_target_and_timeout_cannot_check():
    script = [(stat_argv(*GOOD_PATHS), None, TargetUnreachable("app1", "ssh 255"))]
    why = run(script)
    assert why is not None and why.startswith("cannot check ")
    script = [(stat_argv(*GOOD_PATHS), None, Result(124, b"", b"", True))]
    why = run(script)
    assert why is not None and why.startswith("cannot check ")


def test_unparseable_or_miscounted_output_cannot_check():
    for out in ("garbage\n" * 4, GOOD.splitlines(True)[0], "x 755 /a\n" * 4):
        script = [(stat_argv(*GOOD_PATHS), None, ok(out))]
        why = run(script)
        assert why is not None and why.startswith("cannot check ")


def test_names_with_spaces_are_kept_whole():
    p = "/srv/my app/reload"
    paths = (p, "/srv/my app", "/srv", "/")
    out = lines((0, "755", p), (0, "755", paths[1]), (0, "755", "/srv"), (0, "755", "/"))
    script = [(stat_argv(*paths), None, ok(out)), (readlink_argv(p), None, ok(p + "\n"))]
    assert run(script, p) is None


def test_readlink_failure_cannot_check():
    script = [(stat_argv(*GOOD_PATHS), None, ok(GOOD)), (readlink_argv(APACHECTL), None, ok("", 1))]
    why = run(script)
    assert why is not None and why.startswith("cannot check ")


def test_double_slash_prefix_terminates_and_stats_every_parent():
    """Regression: dirname('//') is '//', so the parent walk must stop at a fixed point."""
    p = "//usr/sbin/reload"
    paths = (p, "//usr/sbin", "//usr", "//")
    out = lines((0, "755", p), (0, "755", paths[1]), (0, "755", "//usr"), (0, "755", "//"))
    script = [
        (stat_argv(*paths), None, ok(out)),
        (readlink_argv(p), None, ok("/usr/sbin/reload\n")),
    ]
    script.append(
        (
            stat_argv("/usr/sbin/reload", "/usr/sbin", "/usr", "/"),
            None,
            ok(GOOD.replace(APACHECTL, "/usr/sbin/reload")),
        )
    )
    assert run(script, p) is None


def test_dotdot_segments_are_statted_lexically_and_terminate():
    p = "/srv/app/../bin/reload"
    paths = (p, "/srv/app/../bin", "/srv/app/..", "/srv/app", "/srv", "/")
    out = lines(*[(0, "755", x) for x in paths])
    script = [(stat_argv(*paths), None, ok(out)), (readlink_argv(p), None, ok(p + "\n"))]
    assert run(script, p) is None


def test_overflowing_output_is_cannot_check():
    """decision 0021: output past the runner's cap is a check that could not run."""
    big = Result(0, b"x", b"", False, True)
    why = run([(stat_argv(*GOOD_PATHS), None, big)])
    assert why is not None and why.startswith("cannot check") and "cap" in why
    script = [(["sh", "-c", 'command -v "$1"', "sh", "apachectl"], None, big)]
    why = run(script, "apachectl")
    assert why is not None and why.startswith("cannot check") and "cap" in why


# ---------------------------------------------- every absolute argument too (final review I4)

PY = "/usr/bin/python3"
PY_OK = [
    (stat_argv(PY, "/usr/bin", "/usr", "/"), None, ok(lines((0, "755", PY), (0, "755", "/usr/bin"), (0, "755", "/usr"), (0, "755", "/")))),
    (readlink_argv(PY), None, ok(PY + "\n")),
]  # fmt: skip


def run_argvs(script, *argvs):
    r = FakeRunner(script)
    res = check_root_argvs(r, list(argvs))
    r.assert_done()
    return res


def test_interpreter_running_an_app_owned_script_is_refused_naming_the_script():
    """Final review I4: root runs /usr/bin/python3 (root's) on a script appowner can edit."""
    p = "/srv/app/reload.py"
    paths = (p, "/srv/app", "/srv", "/")
    out = lines((1001, "644", p), (1001, "755", "/srv/app"), (0, "755", "/srv"), (0, "755", "/"))
    script = [*PY_OK, (stat_argv(*paths), None, ok(out))]
    why = run_argvs(script, [PY, p])
    assert why == f"{p} is writable by a non-root user; it runs as root"


@pytest.mark.parametrize(
    "argv",
    [
        ["/usr/bin/env", "/srv/x/reload"],
        ["env", "FOO=1", "/usr/sbin/apachectl"],
        ["sh", "-c", "/usr/sbin/apachectl -k graceful"],
        ["/bin/bash", "/usr/local/sbin/reload"],
        ["dash", "-c", "x"],
        ["ash", "-c", "x"],
        ["zsh", "-c", "x"],
    ],
)
def test_env_or_a_shell_as_argv0_is_refused_without_any_runner_call(argv):
    """Final review I4: env / a shell runs whatever its arguments say as root."""
    why = run_argvs([], argv)
    assert (
        why is not None
        and argv[0] in why
        and "runs another command; point the config at that command" in why
    )


@pytest.mark.parametrize(
    "argv", [[PY], [PY, "-c", "import os"], ["perl", "-e", "1"], ["node", "-e", "1"]]
)
def test_interpreter_without_a_script_file_is_refused(argv):
    """Final review I4: an interpreter needs an absolute script path that passes the check;
    inline code is never root-safe."""
    why = run_argvs([], argv)
    assert why is not None and argv[0] in why


def test_interpreter_with_inline_code_and_a_file_is_still_refused():
    why = run_argvs([], [PY, "-c", "import x", "/usr/local/sbin/reload.py"])
    assert why is not None and "only `/usr/bin/python3 /absolute/script [args]`" in why


def test_plain_root_owned_command_is_still_allowed_and_each_path_checked_once():
    script = [
        (stat_argv(*GOOD_PATHS), None, ok(GOOD)),
        (readlink_argv(APACHECTL), None, ok(APACHECTL + "\n")),
    ]
    assert run_argvs(script, [APACHECTL, "-t"], [APACHECTL, "-k", "graceful"]) is None


def test_every_absolute_argument_is_checked():
    """A root-owned command handed an app-owned config file is refused, naming the file."""
    conf = "/srv/app/site.conf"
    paths = (conf, "/srv/app", "/srv", "/")
    out = lines((1001, "644", conf), (1001, "755", "/srv/app"), (0, "755", "/srv"), (0, "755", "/"))
    script = [
        (stat_argv(*GOOD_PATHS), None, ok(GOOD)),
        (readlink_argv(APACHECTL), None, ok(APACHECTL + "\n")),
        (stat_argv(*paths), None, ok(out)),
    ]
    why = run_argvs(script, [APACHECTL, "-f", conf, "-t"])
    assert why is not None and conf in why


def test_unchecked_absolute_argument_is_cannot_check():
    conf = "/etc/apache2/x.conf"
    paths = (conf, "/etc/apache2", "/etc", "/")
    script = [
        (stat_argv(*GOOD_PATHS), None, ok(GOOD)),
        (readlink_argv(APACHECTL), None, ok(APACHECTL + "\n")),
        (stat_argv(*paths), None, ok("", rc=1)),
    ]
    why = run_argvs(script, [APACHECTL, "-f", conf])
    assert why is not None and why.startswith("cannot check ")


# ----------------------------------------- launchers, resolved names, inline code, --opt=/path


def good_for(p: str):
    d = posixpath_dir(p)
    rows = [(0, "755", p)] + [(0, "755", x) for x in parents(d)]
    return stat_argv(p, *parents(d)), ok(lines(*rows))


def parents(d: str) -> list[str]:
    out = [d]
    while d != "/":
        d = d.rsplit("/", 1)[0] or "/"
        out.append(d)
    return out


def posixpath_dir(p: str) -> str:
    return p.rsplit("/", 1)[0] or "/"


@pytest.mark.parametrize(
    "argv",
    [
        ["/usr/bin/sudo", "/usr/sbin/apachectl", "graceful"],
        ["timeout", "5", "/usr/sbin/apachectl", "graceful"],
        *[
            [n, "/usr/sbin/apachectl"]
            for n in [
                "ksh",
                "mksh",
                "fish",
                "csh",
                "tcsh",
                "doas",
                "su",
                "runuser",
                "chroot",
                "nice",
                "ionice",
                "nohup",
                "setsid",
                "stdbuf",
                "taskset",
                "xargs",
                "flock",
                "busybox",
                "watch",
                "script",
                "unbuffer",
            ]
        ],
    ],
)
def test_launchers_are_refused_by_name_without_a_runner_call(argv):
    why = run_argvs([], argv)
    assert why == f"{argv[0]} runs another command; point the config at that command"


def test_a_root_owned_link_to_a_shell_is_refused_by_its_resolved_name():
    link = "/usr/local/bin/reload"
    st, out = good_for(link)
    st2, out2 = good_for("/usr/bin/dash")
    script = [
        (st, None, out),
        (readlink_argv(link), None, ok("/usr/bin/dash\n")),
        (st2, None, out2),
    ]
    why = run_argvs(script, [link])
    assert why == f"{link} runs another command; point the config at that command"


def test_a_link_to_an_interpreter_needs_a_script_like_the_interpreter_itself():
    link = "/usr/local/bin/runpy"
    st, out = good_for(link)
    st2, out2 = good_for("/usr/bin/python3.12")
    script = [
        (st, None, out),
        (readlink_argv(link), None, ok("/usr/bin/python3.12\n")),
        (st2, None, out2),
    ]
    why = run_argvs(script, [link, "-c", "x"])
    assert why is not None and "only `" in why and "/absolute/script" in why


@pytest.mark.parametrize(
    "argv",
    [
        ["/usr/bin/python3", "-Sc", "print(1)", "/usr/bin/true"],
        ["/usr/bin/perl", "-we", "1"],
        ["/usr/bin/node", "--eval=1"],
        ["/usr/bin/python3", "-m", "exampleapp.reload"],
        ["/usr/bin/node", "--print", "1", "/usr/bin/true"],
        ["/usr/bin/php", "--exec=1", "/usr/bin/true"],
        ["/usr/bin/lua5.4", "-e", "x", "/usr/bin/true"],
        ["/usr/bin/ruby3.2", "-r", "x", "/usr/bin/true"],
    ],
)
def test_inline_code_options_are_refused_without_a_runner_call(argv):
    why = run_argvs([], argv)
    assert why is not None and ("inline code" in why or "only `" in why)


def test_interpreter_options_after_the_script_are_the_scripts_own():
    """-c after the first absolute argument belongs to the script, not the interpreter."""
    script = list(PY_OK)
    st, out = good_for("/usr/local/sbin/reload.py")
    script += [
        (st, None, out),
        (readlink_argv("/usr/local/sbin/reload.py"), None, ok("/usr/local/sbin/reload.py\n")),
    ]
    assert run_argvs(script, [PY, "/usr/local/sbin/reload.py", "-c", "x"]) is None


def test_opt_equals_path_values_are_chain_checked():
    conf = "/srv/exampleapp/ctl.conf"
    ctl = "/usr/sbin/examplectl"
    st, out = good_for(ctl)
    paths = (conf, "/srv/exampleapp", "/srv", "/")
    bad = lines(
        (1001, "644", conf), (1001, "755", "/srv/exampleapp"), (0, "755", "/srv"), (0, "755", "/")
    )
    script = [
        (st, None, out),
        (readlink_argv(ctl), None, ok(ctl + "\n")),
        (stat_argv(*paths), None, ok(bad)),
    ]
    why = run_argvs(script, [ctl, f"--config={conf}"])
    assert why == f"{conf} is writable by a non-root user; it runs as root"


def test_plain_root_command_with_a_non_path_equals_is_still_allowed():
    script = [
        (stat_argv(*GOOD_PATHS), None, ok(GOOD)),
        (readlink_argv(APACHECTL), None, ok(APACHECTL + "\n")),
    ]
    assert run_argvs(script, [APACHECTL, "graceful"]) is None
    script = [
        (stat_argv(*GOOD_PATHS), None, ok(GOOD)),
        (readlink_argv(APACHECTL), None, ok(APACHECTL + "\n")),
    ]
    assert run_argvs(script, [APACHECTL, "-D", "FOO=bar"]) is None


@pytest.mark.parametrize(
    "argv",
    [
        ["/usr/bin/perl", "-I", "/usr/lib/perl5", "-e", "system('x')"],
        ["/usr/bin/ruby", "-I", "/usr/lib/ruby", "-e", "system('x')"],
        ["/usr/bin/node", "--require", "/x.js", "-e", "1"],
        ["/usr/bin/php", "-d", "/x", "-r", "system('x');"],
        ["/usr/bin/python3", "rel.py", "/usr/bin/true"],
        ["/usr/bin/python3", "-u", "/usr/local/sbin/reload.py"],
    ],
)
def test_interpreter_must_be_followed_by_an_absolute_script(argv):
    """Review I1/I2: argv[1] must be the absolute script; nothing may precede it."""
    why = run_argvs([], argv)
    assert why == (
        f"{argv[0]}: only `{argv[0]} /absolute/script [args]` is allowed; "
        "wrap other forms in a root-owned script"
    )


@pytest.mark.parametrize(
    "argv",
    [
        ["/usr/bin/awk", 'BEGIN{system("x")}', "/usr/share/x.txt"],
        ["/usr/bin/awk", "-f", "/usr/local/lib/x.awk"],
        ["gawk", "-f", "/x.awk"],
        ["/usr/bin/mawk", "-f", "/x.awk"],
    ],
)
def test_awk_is_a_launcher(argv):
    why = run_argvs([], argv)
    assert why == f"{argv[0]} runs another command; point the config at that command"


def test_interpreter_with_a_root_owned_script_first_allows_args_after_it():
    script_path = "/usr/local/sbin/reload.py"
    st, out = good_for(script_path)
    script = [
        *PY_OK,
        (st, None, out),
        (readlink_argv(script_path), None, ok(script_path + "\n")),
    ]
    assert run_argvs(script, [PY, script_path, "-c", "x"]) is None


# ------------------------- final review I4: attached option values and relative paths

NGINX = "/usr/sbin/nginx"
APP_CONF = "/srv/app/nginx.conf"
APP_PATHS = (APP_CONF, "/srv/app", "/srv", "/")
APP_BAD = lines(
    (1001, "644", APP_CONF), (1001, "755", "/srv/app"), (0, "755", "/srv"), (0, "755", "/")
)


def _nginx_ok():
    st, out = good_for(NGINX)
    return [(st, None, out), (readlink_argv(NGINX), None, ok(NGINX + "\n"))]


def test_attached_short_option_path_is_chain_checked():
    """`-c/srv/app/nginx.conf`: an app-owned config can load_module, so it is refused."""
    script = [*_nginx_ok(), (stat_argv(*APP_PATHS), None, ok(APP_BAD))]
    why = run_argvs(script, [NGINX, "-t", f"-c{APP_CONF}"])
    assert why == f"{APP_CONF} is writable by a non-root user; it runs as root"


def test_attached_short_option_root_owned_path_is_allowed():
    conf = "/etc/nginx/nginx.conf"
    st, out = good_for(conf)
    script = [*_nginx_ok(), (st, None, out), (readlink_argv(conf), None, ok(conf + "\n"))]
    assert run_argvs(script, [NGINX, "-t", f"-c{conf}"]) is None


@pytest.mark.parametrize(
    "arg", ["../../srv/app/nginx.conf", "../x", "conf/nginx.conf", "-c../x", "--conf=./x"]
)
def test_relative_path_arguments_are_refused_without_a_runner_call(arg):
    argv = [NGINX, "-t", "-c", arg] if not arg.startswith("-") else [NGINX, "-t", arg]
    why = run_argvs([], argv)
    assert why == f"{arg}: use absolute paths in root-run commands"


@pytest.mark.parametrize("name", ["nsenter", "unshare", "systemd-run", "ssh", "eatmydata"])
def test_more_launchers_are_refused(name):
    why = run_argvs([], [f"/usr/bin/{name}", NGINX, "-t"])
    assert why == f"/usr/bin/{name} runs another command; point the config at that command"
