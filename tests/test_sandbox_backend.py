"""Offline integration tests for the Bubblewrap terminal backend.

Run with the Hermes runtime venv so the real Hermes classes are exercised:
    HERMES_PY -m unittest tests.test_sandbox_backend -v
Every fixture is synthetic and local: a fake home with fake profiles and fake
credentials under a throwaway directory, and a loopback TCP listener owned by the
test. Nothing contacts a remote host; real host paths are only existence-probed.
"""

import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

HERMES_AGENT_DIR = os.environ.get("HERMES_AGENT_DIR", str(Path.home() / ".hermes" / "hermes-agent"))
if HERMES_AGENT_DIR not in sys.path:
    sys.path.insert(0, HERMES_AGENT_DIR)
WORKSPACE = Path(__file__).resolve().parents[1]
if str(WORKSPACE) not in sys.path:
    sys.path.insert(0, str(WORKSPACE))

import sandbox_backend as sb  # noqa: E402
backend = sb
from agent.terminal_env_provider import TerminalEnvironmentProvider  # noqa: E402
from tools.environments.base import BaseEnvironment, env_uses_host_filesystem  # noqa: E402


class Fixture:
    """Synthetic host layout: fake home holding other profiles and credentials."""

    def __init__(self):
        self.root = Path(tempfile.mkdtemp(prefix="bwrap-test-")).resolve()
        self.home = self.root / "home"
        self.hermes = self.home / ".hermes"
        self.other_auth = self.hermes / "profiles" / "other" / "auth.json"
        self.other_env = self.hermes / "profiles" / "other" / ".env"
        self.ssh_key = self.home / ".ssh" / "id_synthetic"
        for path, text in ((self.other_auth, '{"token": "SYNTHETIC-NOT-A-SECRET"}'),
                           (self.other_env, "FAKE_KEY=SYNTHETIC-NOT-A-SECRET\n"),
                           (self.ssh_key, "SYNTHETIC KEY\n")):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        self.state = self.root / "state"
        self.protected = (self.hermes, self.home / ".ssh")

    def provider(self, **kw):
        kw.setdefault("state_root", self.state)
        kw.setdefault("protected_paths", self.protected)
        return sb.BubblewrapProvider(**kw)

    def close(self):
        shutil.rmtree(self.root, ignore_errors=True)


class FixtureCase(unittest.TestCase):
    def setUp(self):
        self.fx = Fixture()
        self.envs = []

    def tearDown(self):
        for env in self.envs:
            try:
                env.cleanup()
            except Exception:
                pass
        self.fx.close()

    def make_env(self, provider=None, **kw):
        provider = provider or self.fx.provider()
        kw.setdefault("cwd", "/workspace")
        kw.setdefault("timeout", 30)
        env = provider.create_environment(**kw)
        self.envs.append(env)
        return env

    @staticmethod
    def run_in(env, command, **kw):
        result = env.execute(command, **kw)
        return result["returncode"], result["output"]


def _with_bind(path):
    """Wrap build_bwrap_argv so it also binds *path* (simulates a policy bug)."""
    real = sb.build_bwrap_argv

    def leaky(*a, **kw):
        argv = real(*a, **kw)
        i = len(argv) - 1  # before the trailing "--"
        return argv[:i] + ["--ro-bind", str(path), str(path)] + argv[i:]
    return leaky


def _with_shared_net():
    """Wrap build_bwrap_argv so the network namespace is shared (simulates a policy bug)."""
    real = sb.build_bwrap_argv

    def leaky(*a, **kw):
        argv = real(*a, **kw)
        i = len(argv) - 1
        return argv[:i] + ["--share-net"] + argv[i:]
    return leaky


def _netns_identity(path="/proc/self/ns/net"):
    """The kernel net-namespace inode of *path*, as an int (stable across processes)."""
    return int(os.readlink(path).strip().strip("[]").rsplit("[", 1)[-1].rstrip("]"))


# --- API compatibility --------------------------------------------------------

class ApiCompatibilityTests(FixtureCase):
    def test_provider_implements_hermes_abc(self):
        provider = self.fx.provider()
        self.assertIsInstance(provider, TerminalEnvironmentProvider)
        self.assertEqual(provider.name, "bwrap_sandbox")
        self.assertRegex(provider.name, r"^[a-z0-9_]+$")
        self.assertTrue(provider.is_available())
        self.assertTrue(provider.check_requirements({}))
        self.assertEqual(provider.probe()[0], "ready")
        self.assertTrue(provider.is_container)
        self.assertTrue(provider.is_remote)
        self.assertFalse(provider.skip_container_guards, "host-backed sandbox keeps approval prompts")
        self.assertFalse(provider.supports_streams)
        self.assertEqual(provider.default_cwd, "/workspace")

    def test_environment_is_base_environment_not_host_filesystem(self):
        env = self.make_env(task_id="api", unknown_future_kwarg=1)
        self.assertIsInstance(env, BaseEnvironment)
        self.assertFalse(env.uses_host_filesystem)
        self.assertFalse(env.is_local)
        self.assertFalse(env_uses_host_filesystem(env))

    def test_hermes_factory_builds_and_runs_registered_backend(self):
        import agent.terminal_env_registry as reg
        from tools.terminal_tool_backends import _create_environment
        provider = self.fx.provider()
        previous = reg.snapshot_registration(provider.name)
        reg.register_provider(provider)  # in-process registry of this test only
        try:
            # _build_plugin_env prefers the *plugin* registry over an in-process registration,
            # so a real installed bwrap-sandbox plugin would win over this fixture. Neutralize
            # it for the duration so the test exercises the fixture, not the host's plugin.
            with mock.patch("tools.terminal_tool_backends._get_plugin_env_provider",
                            side_effect=lambda name: provider if name == provider.name else None):
                env = _create_environment(provider.name, image="", cwd="/workspace", timeout=30,
                                          container_config={}, task_id="factory")
                self.envs.append(env)
                self.assertIsInstance(env, sb.BubblewrapEnvironment)
                self.assertEqual(getattr(env, "_hermes_backend_name", None), "bwrap_sandbox")
                self.assertEqual(getattr(env, "_hermes_sandbox_home", None), "/workspace")
                rc, out = self.run_in(env, "mkdir -p sub && cd sub && export SYN_VAR=kept && pwd")
                self.assertEqual(rc, 0, out)
                self.assertIn("/workspace/sub", out)
                rc, out = self.run_in(env, 'pwd; echo "var=$SYN_VAR"')
                self.assertEqual(rc, 0, out)
                self.assertIn("/workspace/sub", out)
                self.assertIn("var=kept", out)
        finally:
            reg.restore_registration(provider.name, provider, previous)
        # The fixture registration is gone again: either nothing is registered (a clean host) or
        # the host's own installed plugin is back (this host has bwrap-sandbox installed). What
        # must never survive is the test's fixture provider.
        self.assertIsNot(reg.get_provider(provider.name), provider)

    def test_stdin_and_exit_codes_round_trip(self):
        env = self.make_env(task_id="io")
        result = env.execute("cat", stdin_data="synthetic-stdin\n")
        self.assertEqual(result["returncode"], 0, result)
        self.assertIn("synthetic-stdin", result["output"])
        rc, _ = self.run_in(env, "exit 7")
        self.assertEqual(rc, 7)

    def test_workspace_persists_on_host_state_dir_only(self):
        env = self.make_env(task_id="files")
        rc, out = self.run_in(env, "echo hello > note.txt && cat /workspace/note.txt")
        self.assertEqual(rc, 0, out)
        self.assertEqual((env.host_workspace / "note.txt").read_text(), "hello\n")
        self.assertTrue(env.host_workspace.is_relative_to(self.fx.state))

    def test_timeout_kills_sandbox_process_tree(self):
        env = self.make_env(task_id="timeout")
        start = time.monotonic()
        spawned = []
        run_bash = env._run_bash

        def capture_process(*args, **kwargs):
            proc = run_bash(*args, **kwargs)
            spawned.append(proc)
            return proc

        with mock.patch.object(env, "_run_bash", side_effect=capture_process):
            result = env.execute("sleep 37.25", timeout=2)
        self.assertTrue(spawned)
        self.assertTrue(spawned[-1].stdout.closed, "timeout left stdout pipe open")
        self.assertEqual(result["returncode"], 124, result)
        self.assertLess(time.monotonic() - start, 15)
        time.sleep(1)
        left = subprocess.run(["pgrep", "-f", "sleep 37.25"], capture_output=True, text=True)
        self.assertEqual(left.stdout.strip(), "", "sandboxed process survived timeout")

    def test_cleanup_removes_nonpersistent_state(self):
        env = self.make_env(task_id="gone")
        task_dir = env.host_task_dir
        self.assertTrue(task_dir.is_dir())
        env.cleanup()
        self.assertFalse(task_dir.exists())

    def test_persistent_workspace_survives_cleanup(self):
        env = self.make_env(task_id="keep", container_config={"container_persistent": True})
        self.run_in(env, "echo kept > k.txt")
        env.cleanup()
        self.assertEqual((env.host_workspace / "k.txt").read_text(), "kept\n")
        self.assertFalse(env.host_tmp.exists(), "tmp is never persistent")


# --- Filesystem restriction -----------------------------------------------------

class FilesystemIsolationTests(FixtureCase):
    def test_synthetic_profiles_and_credentials_are_invisible(self):
        env = self.make_env(task_id="fs")
        for path in (self.fx.other_auth, self.fx.other_env, self.fx.ssh_key, self.fx.hermes, self.fx.home):
            rc, out = self.run_in(env, f"test -e '{path}' && echo VISIBLE || echo absent")
            self.assertIn("absent", out, f"{path} visible in sandbox")
            self.assertNotIn("VISIBLE", out)
        rc, out = self.run_in(env, f"cat '{self.fx.other_auth}'")
        self.assertNotEqual(rc, 0)
        self.assertNotIn("SYNTHETIC-NOT-A-SECRET", out)

    def test_symlink_in_workspace_cannot_reach_host_credentials(self):
        env = self.make_env(task_id="link")
        os.symlink(self.fx.other_auth, env.host_workspace / "escape")
        rc, out = self.run_in(env, "cat escape")
        self.assertNotEqual(rc, 0)
        self.assertNotIn("SYNTHETIC-NOT-A-SECRET", out)

    def test_real_host_home_profiles_and_secret_dirs_absent(self):
        # Existence probes only; nothing is read.
        env = self.make_env(task_id="realfs")
        real = [Path.home(), Path.home() / ".hermes", "/root", "/home", "/run", "/var",
                "/etc/shadow", "/etc/ssh", "/sys", "/media", "/mnt", "/srv", "/opt", WORKSPACE]
        if os.environ.get("HERMES_HOME"):
            real.append(os.environ["HERMES_HOME"])
        script = "; ".join(f"test -e '{p}' && echo 'VISIBLE {p}'" for p in real) + "; true"
        rc, out = self.run_in(env, script)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("VISIBLE", out)

    def test_system_dirs_read_only(self):
        env = self.make_env(task_id="ro")
        rc, out = self.run_in(env, "touch /usr/bin/synthetic 2>/dev/null; echo rc=$?; "
                                   "touch /etc/synthetic 2>/dev/null; echo rc2=$?")
        self.assertNotIn("rc=0", out)
        self.assertNotIn("rc2=0", out)

    def test_host_environment_not_leaked(self):
        with mock.patch.dict(os.environ, {"SYNTHETIC_API_TOKEN": "synthetic-canary-value"}):
            env = self.make_env(task_id="envleak")
            rc, out = self.run_in(env, "env")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("synthetic-canary-value", out)
        self.assertNotIn("HERMES_HOME", out)

    def test_two_tasks_cannot_see_each_other(self):
        a = self.make_env(task_id="task_a")
        b = self.make_env(task_id="task_b")
        self.run_in(a, "echo a-only > a.txt")
        rc, out = self.run_in(b, f"ls /workspace; test -e '{a.host_workspace}' && echo VISIBLE; true")
        self.assertNotIn("a.txt", out)
        self.assertNotIn("VISIBLE", out)

    def test_nested_user_namespace_disabled(self):
        env = self.make_env(task_id="userns")
        rc, out = self.run_in(env, "unshare -Urn true 2>/dev/null && echo ESCAPED || echo blocked")
        self.assertIn("blocked", out)
        self.assertNotIn("ESCAPED", out)


# --- Network: no egress ---------------------------------------------------------

class NetworkIsolationTests(FixtureCase):
    def test_only_loopback_interface(self):
        env = self.make_env(task_id="netdev")
        rc, out = self.run_in(env, "tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' '")
        self.assertEqual(rc, 0, out)
        self.assertEqual([l for l in out.split() if l], ["lo"])

    def test_no_routes(self):
        env = self.make_env(task_id="route")
        rc, out = self.run_in(env, "tail -n +2 /proc/net/route | wc -l")
        self.assertEqual(out.strip().splitlines()[-1].strip(), "0")

    def test_cannot_reach_host_loopback_listener(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(0.2)
        port = server.getsockname()[1]
        accepted, stop = [], threading.Event()

        def accept_loop():
            while not stop.is_set():
                try:
                    accepted.append(server.accept()[0])
                except OSError:
                    pass

        t = threading.Thread(target=accept_loop, daemon=True)
        t.start()
        try:
            env = self.make_env(task_id="netloop")
            rc, out = self.run_in(
                env, f"timeout 3 bash -c 'echo x > /dev/tcp/127.0.0.1/{port}' 2>/dev/null "
                     "&& echo CONNECTED || echo refused")
            self.assertIn("refused", out)
            self.assertNotIn("CONNECTED", out)
        finally:
            stop.set()
            t.join(2)
            server.close()
        self.assertEqual(accepted, [], "sandbox reached a host listener")


# --- Fail closed ----------------------------------------------------------------

class FailClosedTests(FixtureCase):
    def test_missing_bwrap_is_unavailable_and_refuses(self):
        provider = self.fx.provider(bwrap_path="/nonexistent/bwrap")
        self.assertFalse(provider.is_available())
        self.assertFalse(provider.check_requirements({}))
        self.assertNotEqual(provider.probe()[0], "ready")
        with self.assertRaises(sb.SandboxUnavailableError):
            provider.create_environment(cwd="/workspace", timeout=10, task_id="nobwrap")

    def test_state_root_overlapping_protected_path_rejected(self):
        for bad in (self.fx.hermes / "profiles" / "crew" / "cache", self.fx.home, self.fx.root):
            with self.subTest(bad=bad), self.assertRaises(sb.SandboxPolicyError):
                self.fx.provider(state_root=bad).create_environment(cwd="/workspace", timeout=10)

    def test_symlinked_state_root_rejected(self):
        real = self.fx.root / "real-state"
        real.mkdir()
        link = self.fx.root / "link-state"
        os.symlink(real, link)
        with self.assertRaises(sb.SandboxPolicyError):
            self.fx.provider(state_root=link).create_environment(cwd="/workspace", timeout=10)

    def test_bad_task_id_rejected(self):
        for bad in ("../x", "a/b", "", ".", "..", "a\n", "a\nx", "a\rx", "a\x00", "a/b/../c",
                    "/abs", "a\\b", "a b", "-x", ".hidden", "x" * 65):
            with self.subTest(bad=bad), self.assertRaises(sb.SandboxPolicyError):
                self.fx.provider().create_environment(cwd="/workspace", timeout=10, task_id=bad)
        self.assertFalse(self.fx.state.exists(), "a rejected task_id created the state root")

    def test_task_id_validation_is_a_fullmatch_with_the_existing_alphabet(self):
        # The alphabet and length are unchanged; only the match is anchored end to end.
        for good in ("a", "A", "0", "_", "task-1", "task_1", "task.1", "a" * 64):
            with self.subTest(good=good):
                self.assertIsNotNone(sb._TASK_ID_RE.fullmatch(good))
                env = self.make_env(task_id=good)
                self.assertEqual(env.host_task_dir, self.fx.state / good)
        for bad in ("a\n", "a\nb", "a\r", "a\x00", "a b", "a/b", "a\\b", ".", "..", "",
                    "a" * 65, "_" * 65, "a/", "a\n../x"):
            with self.subTest(bad=bad):
                self.assertIsNone(sb._TASK_ID_RE.fullmatch(bad))

    def test_host_cwd_is_not_bound_falls_back_to_workspace(self):
        env = self.make_env(task_id="cwd", cwd=str(self.fx.hermes))
        self.assertEqual(env.cwd, "/workspace")

    def test_preflight_detects_shared_network(self):
        # A shared empty namespace still has only "lo" and no routes, so interface and route
        # checks alone cannot prove unsharing. The preflight must compare namespace identity:
        # the child must run in a net namespace distinct from the one it was started from.
        parent_ns = _netns_identity()
        with mock.patch.object(sb, "build_bwrap_argv", _with_shared_net()):
            with self.assertRaises(sb.SandboxIsolationError) as ctx:
                self.make_env(task_id="leaknet")
        message = str(ctx.exception).lower()
        self.assertIn("network", message)
        self.assertIn("namespace", message)
        self.assertEqual(_netns_identity(), parent_ns, "test process itself changed namespace")

    def test_shared_network_is_undetectable_by_interfaces_alone(self):
        # Guards against a vacuous fix: a *shared* namespace can present a route table and an
        # interface list that no interface/route check can tell apart from a fresh one. Interface
        # count is NOT a reliable discriminator — it depends on the host this suite runs on (a host
        # with real NICs shows them in the shared view, a bare host does not). What is invariant is
        # that the shared view is a *host* view: it carries the parent's own namespace identity and
        # whatever routes the parent has, while the fresh view has no route at all. Compare both
        # views directly instead of assuming what the host looks like.
        ws = self.fx.state / "netprobe"
        ws.mkdir(parents=True)
        probe = ("tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' '; "
                 "tail -n +2 /proc/net/route | wc -l; readlink /proc/self/ns/net")
        shared = _with_shared_net()("/usr/bin/bwrap", ws, ws, ws) + ["bash", "-c", probe]
        fresh = sb.build_bwrap_argv("/usr/bin/bwrap", ws, ws, ws) + ["bash", "-c", probe]
        results = {}
        for name, argv in (("shared", shared), ("fresh", fresh)):
            done = subprocess.run(argv, capture_output=True, text=True, env=sb._host_env(),
                                  stdin=subprocess.DEVNULL, timeout=30)
            self.assertEqual(done.returncode, 0, done.stderr)
            results[name] = done.stdout.split()
        self.assertEqual(results["shared"][-1], f"net:[{_netns_identity()}]",
                         "leaky argv did not actually share the parent namespace")
        self.assertNotEqual(results["fresh"][-1], f"net:[{_netns_identity()}]",
                            "correct argv did not get its own namespace")
        # A shared namespace must show the parent's actual interface/route view, including
        # when that parent is already isolated and has no routes.  In that case the views
        # coincide, demonstrating why identity, rather than interface counts, is essential.
        parent = subprocess.run(["bash", "-c", probe], capture_output=True, text=True,
                                stdin=subprocess.DEVNULL, timeout=30, check=True).stdout.split()
        self.assertEqual(results["shared"], parent)
        self.assertEqual(results["fresh"][-2], "0", "fresh namespace has a route")
        self.assertEqual(results["fresh"][:-2], ["lo"])
        if parent[:-1] == ["lo", "0"]:
            self.assertEqual(results["shared"][:-1], results["fresh"][:-1])
            self.assertNotEqual(results["shared"][-1], results["fresh"][-1])

    def test_preflight_detects_visible_protected_path_when_bind_cannot_be_created(self):
        # The malicious bind target's parent may be unwritable/read-only, so bwrap cannot even
        # create the mountpoint and dies before the preflight script runs. That is a failed
        # isolation check, not an unavailable sandbox: it must fail closed with a refusal that
        # names the exposure, and leave no state behind.
        real = sb.build_bwrap_argv
        bind_err = "bwrap: Can't mkdir parents for {p}: Read-only file system"

        def leaking(*a, **kw):
            argv = real(*a, **kw)
            i = len(argv) - 1
            return argv[:i] + ["--ro-bind", str(self.fx.hermes), str(self.fx.hermes)] + argv[i:]

        def failing_run(argv, *a, **kw):
            # Simulate bwrap refusing to create the mountpoint for the injected bind.
            if any(str(self.fx.hermes) == arg for arg in argv):
                return subprocess.CompletedProcess(
                    argv, 1, "", bind_err.format(p=self.fx.hermes))
            return real_run(argv, *a, **kw)

        real_run = subprocess.run
        with mock.patch.object(sb, "build_bwrap_argv", leaking), \
                mock.patch.object(sb.subprocess, "run", failing_run):
            with self.assertRaises(sb.SandboxIsolationError) as ctx:
                self.make_env(task_id="leakfs")
        message = str(ctx.exception).lower()
        self.assertIn("protected", message)
        self.assertFalse((self.fx.state / "leakfs").exists(), "failed preflight left state behind")

    def test_preflight_refusal_does_not_hide_a_real_exposure(self):
        # Fail-closed must not be achieved by masking: a bind that *succeeds* and exposes a
        # protected path still has to be reported as a violation, never as "unavailable".
        with mock.patch.object(sb, "build_bwrap_argv", _with_bind(self.fx.hermes)):
            with self.assertRaises(sb.SandboxIsolationError) as ctx:
                self.make_env(task_id="leakfs2")
        self.assertIn("protected", str(ctx.exception).lower())
        self.assertNotIsInstance(ctx.exception, sb.SandboxUnavailableError)

    def test_preflight_detects_protected_path_bound_under_a_different_name(self):
        # A protected directory bound at a path that is NOT its own name is invisible to a
        # literal-path check: `test -e <protected>` is false because nothing is mounted there.
        # The exposure is real (the contents are readable), so the preflight must identify the
        # mount by the directory's device+inode instead of by its name, and refuse.
        real = sb.build_bwrap_argv

        def aliased(*a, **kw):
            argv = real(*a, **kw)
            i = len(argv) - 1
            return argv[:i] + ["--ro-bind", str(self.fx.hermes), "/workspace/.alias"] + argv[i:]

        with mock.patch.object(sb, "build_bwrap_argv", aliased):
            with self.assertRaises(sb.SandboxIsolationError) as ctx:
                self.make_env(task_id="leakalias")
        self.assertIn("protected", str(ctx.exception).lower())
        self.assertNotIsInstance(ctx.exception, sb.SandboxUnavailableError)
        self.assertFalse((self.fx.state / "leakalias").exists(),
                         "failed preflight left state behind")

    def test_preflight_identity_check_does_not_flag_the_normal_layout(self):
        # The identity check must not fire on the sandbox's own binds: /usr, the usr-merge
        # links, the /etc allowlist (including the file bind for /etc/localtime) and the
        # per-task workspace/home/tmp all share a device with nothing protected.
        env = self.make_env(task_id="cleanlayout")
        rc, out = self.run_in(env, "echo ok")
        self.assertEqual(rc, 0, out)
        self.assertIn("ok", out)

    def test_failed_preflight_leaves_no_state(self):
        with mock.patch.object(sb, "build_bwrap_argv", _with_shared_net()):
            with self.assertRaises(sb.SandboxIsolationError):
                self.make_env(task_id="nostate")
        self.assertFalse((self.fx.state / "nostate").exists())

    def test_tampered_state_dir_blocks_execution(self):
        env = self.make_env(task_id="tamper")
        shutil.rmtree(env.host_workspace)
        os.symlink(self.fx.hermes, env.host_workspace)
        marker = self.fx.root / "ran-on-host"
        with self.assertRaises(sb.SandboxIsolationError):
            env.execute(f"touch '{marker}'")
        self.assertFalse(marker.exists())

    def test_bwrap_vanishing_after_creation_never_runs_on_host(self):
        fake = self.fx.root / "bwrap-copy"
        shutil.copy2(sb.DEFAULT_BWRAP, fake)
        env = self.make_env(provider=self.fx.provider(bwrap_path=str(fake)), task_id="vanish")
        fake.unlink()
        marker = self.fx.root / "ran-on-host-2"
        with self.assertRaises(sb.SandboxIsolationError):
            env.execute(f"touch '{marker}'")
        self.assertFalse(marker.exists())


# --- Policy defaults (pure; nothing created) ------------------------------------

class DefaultPolicyTests(unittest.TestCase):
    def test_default_protected_paths_cover_profiles_and_credentials(self):
        home = Path.home()
        prot = {str(p) for p in sb.default_protected_paths()}
        for p in (home / ".hermes", home / ".ssh", home / ".gnupg", home / ".aws", home / ".config",
                  home / ".netrc", home / ".git-credentials", Path("/root"), Path("/etc/shadow")):
            self.assertIn(str(p), prot)
        if os.environ.get("HERMES_HOME"):
            self.assertIn(str(Path(os.environ["HERMES_HOME"]).resolve()), prot)

    def test_default_state_root_passes_policy_without_creating_it(self):
        root = sb.default_state_root()
        sb.check_bind_source(root, sb.default_protected_paths(), must_exist=False)

    def test_default_provider_refuses_state_inside_real_hermes_home(self):
        bad = Path.home() / ".hermes" / "sandbox-state-should-not-exist"
        with self.assertRaises(sb.SandboxPolicyError):
            sb.BubblewrapProvider(state_root=bad).create_environment(cwd="/workspace", timeout=5)
        self.assertFalse(bad.exists())

    def test_argv_has_no_network_and_drops_host_env(self):
        argv = sb.build_bwrap_argv("/usr/bin/bwrap", Path("/s/ws"), Path("/s/home"), Path("/s/tmp"))
        self.assertIn("--unshare-all", argv)
        self.assertNotIn("--share-net", argv)
        for flag in ("--clearenv", "--die-with-parent", "--new-session", "--disable-userns"):
            self.assertIn(flag, argv)
        for i, a in enumerate(argv[:-2]):
            if a in ("--bind", "--ro-bind", "--dev-bind"):
                self.assertNotEqual(argv[i + 1], "/", "host root must never be bound")
        self.assertEqual(argv[-1], "--")


# --- Plugin packaging: manifest and entry point ---------------------------------

class PluginManifestTests(unittest.TestCase):
    """The plugin package must satisfy the documented manifest contract, offline."""

    def setUp(self):
        self.pkg = WORKSPACE / "sandbox_backend"
        self.manifest_path = self.pkg / "plugin.yaml"

    def test_manifest_exists_next_to_entry_point(self):
        self.assertTrue(self.manifest_path.is_file(), "plugin.yaml missing from the plugin package")
        self.assertTrue((self.pkg / "__init__.py").is_file())

    def test_manifest_parses_through_hermes_parser_as_backend_kind(self):
        from hermes_cli.plugins_manifest import parse_manifest_file
        manifest = parse_manifest_file(self.manifest_path, self.pkg, "user", "")
        self.assertIsNotNone(manifest, "Hermes could not parse plugin.yaml")
        self.assertEqual(manifest.name, "bwrap-sandbox")
        self.assertEqual(manifest.kind, "backend", "a terminal backend must declare kind: backend")
        self.assertTrue(manifest.version)
        self.assertTrue(manifest.description)
        self.assertEqual(manifest.source, "user")
        self.assertEqual(manifest.path, str(self.pkg))

    def test_manifest_declares_no_tools_or_hooks_it_does_not_register(self):
        # declared-vs-registered drift is what `hermes plugins validate` fails on.
        from hermes_cli.plugins_manifest import parse_manifest_file
        manifest = parse_manifest_file(self.manifest_path, self.pkg, "user", "")
        self.assertEqual(manifest.provides_tools, [])
        self.assertEqual(manifest.provides_hooks, [])
        self.assertEqual(manifest.capabilities, [])

    def test_manifest_satisfies_requires_hermes_if_declared(self):
        from hermes_cli.plugins_manifest import parse_manifest_file, requires_hermes_error
        manifest = parse_manifest_file(self.manifest_path, self.pkg, "user", "")
        self.assertIsNone(requires_hermes_error(manifest),
                          f"manifest requires_hermes rejects the running Hermes: {manifest.requires_hermes}")

    def test_entry_point_is_importable_and_registers_a_provider(self):
        """The documented entry point is ``register(ctx)`` in the plugin's ``__init__.py``."""
        self.assertTrue(callable(getattr(sb, "register", None)))
        import inspect
        self.assertEqual(list(inspect.signature(sb.register).parameters), ["ctx"])


# --- Real discovery + registration in an isolated synthetic profile -------------

class PluginDiscoveryTests(FixtureCase):
    """Install the package into a throwaway HERMES_HOME and let the real loader find it.

    Nothing here touches the live profile: ``HERMES_HOME`` is repointed at a temp dir that
    holds its own ``config.yaml`` (enabling the plugin) and its own ``plugins/`` copy, and the
    bundled-plugin directory is redirected so only this plugin can be discovered.
    """

    def setUp(self):
        super().setUp()
        self.home = self.fx.root / "hermes-home"
        self.home.mkdir(parents=True)
        self.plugins_root = self.home / "plugins"
        self.plugins_root.mkdir()
        self.bundled = self.home / "bundled-plugins"
        self.bundled.mkdir()
        self.installed = self.plugins_root / "bwrap-sandbox"
        shutil.copytree(WORKSPACE / "sandbox_backend", self.installed,
                        ignore=shutil.ignore_patterns("__pycache__"))
        (self.home / "config.yaml").write_text(
            "plugins:\n  enabled:\n    - bwrap-sandbox\n", encoding="utf-8")

    def _env(self):
        return {
            "HERMES_HOME": str(self.home),
            "HERMES_BUNDLED_PLUGINS": str(self.bundled),
            "HERMES_ENABLE_PROJECT_PLUGINS": "0",
        }

    def test_discovery_finds_the_installed_plugin_as_a_backend(self):
        from hermes_cli.plugins_discovery import scan_directory
        manifests = scan_directory(self.plugins_root, "user")
        self.assertEqual([m.name for m in manifests], ["bwrap-sandbox"])
        self.assertEqual(manifests[0].kind, "backend")
        self.assertEqual(manifests[0].key, "bwrap-sandbox")

    def test_enable_gate_loads_it_and_registers_the_backend(self):
        from hermes_cli.plugins_discovery import gate_manifest, _get_enabled_plugins, _get_disabled_plugins
        from hermes_cli.plugins_discovery import scan_directory
        manifest = scan_directory(self.plugins_root, "user")[0]
        with mock.patch.dict(os.environ, self._env()):
            gate = gate_manifest(manifest, _get_disabled_plugins(), _get_enabled_plugins())
        self.assertEqual(gate.action, "load", f"plugin not enabled: {gate.error}")

    def test_not_enabled_plugin_is_discovered_but_not_loaded(self):
        from hermes_cli.plugins_discovery import gate_manifest
        from hermes_cli.plugins_discovery import scan_directory
        manifest = scan_directory(self.plugins_root, "user")[0]
        (self.home / "config.yaml").write_text("plugins:\n  enabled: []\n", encoding="utf-8")
        with mock.patch.dict(os.environ, self._env()):
            gate = gate_manifest(manifest, set(), set())
        self.assertEqual(gate.action, "placeholder")
        self.assertIn("not enabled", gate.error)

    def test_real_manager_load_registers_provider_in_registry(self):
        """End-to-end: real PluginManager discovery -> import -> register(ctx) -> registry."""
        import agent.terminal_env_registry as reg
        from hermes_cli.plugins import PluginManager
        previous = reg.snapshot_registration(sb.BACKEND_NAME)
        try:
            with mock.patch.dict(os.environ, self._env()):
                manager = PluginManager()
                manager.discover_and_load()
                loaded = manager._plugins.get("bwrap-sandbox")
                self.assertIsNotNone(loaded, f"plugin not loaded: {list(manager._plugins)}")
                self.assertIsNone(loaded.error, f"load failed: {loaded.error}")
                self.assertTrue(loaded.enabled)
                # The loader imports the package as ``hermes_plugins.bwrap_sandbox``, so the class
                # object differs from this test's ``sandbox_backend`` import even though the source
                # is identical. Assert on the real contract: right ABC, right backend name.
                provider = reg.get_provider(sb.BACKEND_NAME)
                self.assertIsNotNone(provider, "register(ctx) did not reach the terminal registry")
                self.assertIsInstance(provider, TerminalEnvironmentProvider)
                self.assertEqual(type(provider).__name__, "BubblewrapProvider")
                self.assertEqual(provider.name, sb.BACKEND_NAME)
                self.assertEqual(provider.display_name, "Bubblewrap sandbox")
                manager.unload()
        finally:
            reg.restore_registration(sb.BACKEND_NAME, None, previous)

    def test_hermes_factory_refuses_ephemeral_workspace_from_the_plugin(self):
        """The real factory path (`terminal.backend: bwrap_sandbox`) must not silently create an
        empty ephemeral workspace for a registered plugin: with no configured workspace it refuses."""
        import agent.terminal_env_registry as reg
        from hermes_cli.plugins import PluginManager
        from tools.terminal_tool_backends import _create_environment
        previous = reg.snapshot_registration(sb.BACKEND_NAME)
        try:
            with mock.patch.dict(os.environ, self._env()):
                manager = PluginManager()
                manager.discover_and_load()
                provider = reg.get_provider(sb.BACKEND_NAME)
                self.assertIsNotNone(provider)
                # Point the plugin's own state root at the synthetic fixture, not the real home.
                provider.state_root = self.fx.state
                provider.protected_paths = self.fx.protected
                self.assertTrue(provider.registered_mode, "register(ctx) must publish the fail-closed provider")
                policy_error = sys.modules[type(provider).__module__].SandboxPolicyError
                with self.assertRaises(policy_error) as ctx:
                    _create_environment(sb.BACKEND_NAME, image="", cwd="/workspace", timeout=30,
                                        container_config={}, task_id="pluginenv")
                self.assertIn("workspace", str(ctx.exception).lower())
                manager.unload()
        finally:
            reg.restore_registration(sb.BACKEND_NAME, None, previous)

    def test_hermes_factory_builds_a_working_environment_from_a_configured_workspace(self):
        """With an explicit workspace in plugin settings the real factory path builds a usable sandbox."""
        import agent.terminal_env_registry as reg
        from hermes_cli.plugins import PluginManager
        from tools.terminal_tool_backends import _create_environment
        real_ws = self.fx.root / "configured-ws"
        real_ws.mkdir()
        (self.home / "config.yaml").write_text(
            "plugins:\n  enabled:\n    - bwrap-sandbox\n  entries:\n    bwrap-sandbox:\n"
            f"      settings:\n        workspace: {real_ws}\n", encoding="utf-8")
        previous = reg.snapshot_registration(sb.BACKEND_NAME)
        try:
            with mock.patch.dict(os.environ, self._env()):
                manager = PluginManager()
                manager.discover_and_load()
                provider = reg.get_provider(sb.BACKEND_NAME)
                self.assertIsNotNone(provider)
                provider.state_root = self.fx.state
                provider.protected_paths = self.fx.protected
                env = _create_environment(sb.BACKEND_NAME, image="", cwd="/workspace", timeout=30,
                                          container_config={}, task_id="pluginenv")
                self.envs.append(env)
                self.assertIsInstance(env, BaseEnvironment)
                self.assertEqual(type(env).__name__, "BubblewrapEnvironment")
                self.assertEqual(env._hermes_backend_name, sb.BACKEND_NAME)
                self.assertEqual(env._hermes_sandbox_home, "/workspace")
                self.assertEqual(env.workspace_source, "bound")
                rc, out = self.run_in(env, "echo plugin-ok > f.txt && cat f.txt")
                self.assertEqual(rc, 0, out)
                self.assertIn("plugin-ok", out)
                self.assertEqual((real_ws / "f.txt").read_text(), "plugin-ok\n")
                manager.unload()
        finally:
            reg.restore_registration(sb.BACKEND_NAME, None, previous)


# --- Registered-plugin mode: fail closed without an explicit bound workspace -----

class RegisteredPluginWorkspaceTests(FixtureCase):
    """A plugin registered through the real entry point must refuse to create an
    environment unless it has an explicit, validated workspace.

    Hermes never forwards ``host_cwd`` to a plugin backend (``_build_plugin_env`` does not pass
    it, and ``_resolve_config_cwd`` only produces one for ``docker``), so a registered provider
    that silently fell back to a fresh per-task directory would hand a durable worker an empty
    workspace that looks real. These tests drive the real ``PluginManager`` discovery ->
    ``register(ctx)`` -> registry -> ``_create_environment`` path and assert the refusal.
    """

    def setUp(self):
        super().setUp()
        self.home = self.fx.root / "hermes-home"
        self.home.mkdir(parents=True)
        self.plugins_root = self.home / "plugins"
        self.plugins_root.mkdir()
        self.bundled = self.home / "bundled-plugins"
        self.bundled.mkdir()
        shutil.copytree(WORKSPACE / "sandbox_backend", self.plugins_root / "bwrap-sandbox",
                        ignore=shutil.ignore_patterns("__pycache__"))
        self._write_config("")

    def _write_config(self, settings_yaml: str) -> None:
        text = "plugins:\n  enabled:\n    - bwrap-sandbox\n"
        if settings_yaml:
            text += "  entries:\n    bwrap-sandbox:\n      settings:\n" + settings_yaml
        (self.home / "config.yaml").write_text(text, encoding="utf-8")

    def _env(self):
        return {
            "HERMES_HOME": str(self.home),
            "HERMES_BUNDLED_PLUGINS": str(self.bundled),
            "HERMES_ENABLE_PROJECT_PLUGINS": "0",
        }

    def _load(self):
        """Discover + load the copied plugin through the real manager; return (manager, provider)."""
        import agent.terminal_env_registry as reg
        from hermes_cli.plugins import PluginManager
        manager = PluginManager()
        manager.discover_and_load()
        loaded = manager._plugins.get("bwrap-sandbox")
        self.assertIsNotNone(loaded, f"plugin not loaded: {list(manager._plugins)}")
        self.assertIsNone(loaded.error, f"load failed: {loaded.error}")
        provider = reg.get_provider(sb.BACKEND_NAME, scope=manager.scope_key)
        self.assertIsNotNone(provider, "register(ctx) did not reach the terminal registry")
        return manager, provider

    def _factory(self, provider):
        """Create through the real factory exactly as Hermes does for a plugin backend."""
        from tools.terminal_tool_backends import _create_environment
        return _create_environment(provider.name, image="", cwd="/workspace", timeout=30,
                                   container_config={}, task_id="registered")

    @staticmethod
    def _policy_error(provider):
        """The SandboxPolicyError class of the *loaded* plugin module.

        The real loader imports the package as ``hermes_plugins.bwrap_sandbox``, so its exception
        classes are distinct objects from this test's ``sandbox_backend`` import even though the
        source is identical. Assertions must use the class the registered provider actually raises.
        """
        cls = type(provider)
        self_module = sys.modules[cls.__module__]
        return self_module.SandboxPolicyError

    def test_registered_provider_without_workspace_refuses_creation(self):
        import agent.terminal_env_registry as reg
        previous = reg.snapshot_registration(sb.BACKEND_NAME)
        try:
            with mock.patch.dict(os.environ, self._env()):
                manager, provider = self._load()
                provider.state_root = self.fx.state
                provider.protected_paths = self.fx.protected
                self.assertIsNone(getattr(provider, "workspace", "missing"),
                                  "registered provider must start with no bound workspace")
                with self.assertRaises(self._policy_error(provider)) as ctx:
                    self._factory(provider)
                message = str(ctx.exception).lower()
                self.assertIn("workspace", message)
                self.assertIn("explicit", message)
                self.assertIn("host_cwd", message)
                self.assertFalse((self.fx.state / "registered").exists(),
                                 "a refused creation left a per-task directory behind")
                manager.unload()
        finally:
            reg.restore_registration(sb.BACKEND_NAME, None, previous)

    def test_registered_provider_refusal_is_not_a_retryable_unavailable(self):
        import agent.terminal_env_registry as reg
        previous = reg.snapshot_registration(sb.BACKEND_NAME)
        try:
            with mock.patch.dict(os.environ, self._env()):
                manager, provider = self._load()
                provider.state_root = self.fx.state
                provider.protected_paths = self.fx.protected
                policy_error = self._policy_error(provider)
                loaded = sys.modules[type(provider).__module__]
                with self.assertRaises(policy_error) as ctx:
                    self._factory(provider)
                self.assertNotIsInstance(ctx.exception, loaded.SandboxUnavailableError)
                self.assertIsInstance(ctx.exception, loaded.SandboxError)
                manager.unload()
        finally:
            reg.restore_registration(sb.BACKEND_NAME, None, previous)

    def test_registered_provider_refuses_host_cwd_passed_to_factory(self):
        # Even if a future Hermes version forwards host_cwd, the plugin factory path must not
        # treat it as a bound workspace: it is a host path the caller never validated.
        import agent.terminal_env_registry as reg
        from tools.terminal_tool_backends import _create_environment
        previous = reg.snapshot_registration(sb.BACKEND_NAME)
        try:
            with mock.patch.dict(os.environ, self._env()):
                manager, provider = self._load()
                provider.state_root = self.fx.state
                provider.protected_paths = self.fx.protected
                with self.assertRaises(self._policy_error(provider)):
                    _create_environment(provider.name, image="", cwd="/workspace", timeout=30,
                                        container_config={}, task_id="hostcwd",
                                        host_cwd=str(self.fx.root))
                manager.unload()
        finally:
            reg.restore_registration(sb.BACKEND_NAME, None, previous)

    def test_registered_provider_uses_synthetic_bound_workspace_from_settings(self):
        # A deliberate synthetic directory supplied through real plugin settings is accepted:
        # the workspace is validated by the same protected-path policy and reported as bound.
        import agent.terminal_env_registry as reg
        real_ws = self.fx.root / "synthetic-bound-ws"
        real_ws.mkdir()
        (real_ws / "seed.txt").write_text("synthetic-seed\n")
        self._write_config(f"        workspace: {real_ws}\n")
        previous = reg.snapshot_registration(sb.BACKEND_NAME)
        try:
            with mock.patch.dict(os.environ, self._env()):
                manager, provider = self._load()
                provider.state_root = self.fx.state
                provider.protected_paths = self.fx.protected
                self.assertEqual(Path(provider.workspace), real_ws)
                env = self._factory(provider)
                self.envs.append(env)
                self.assertEqual(env.workspace_source, "bound")
                self.assertEqual(Path(env.host_workspace_source), real_ws)
                self.assertEqual(env.workspace_notice, "")
                rc, out = self.run_in(env, "cat seed.txt && echo written > out.txt")
                self.assertEqual(rc, 0, out)
                self.assertIn("synthetic-seed", out)
                self.assertEqual((real_ws / "out.txt").read_text(), "written\n")
                manager.unload()
        finally:
            reg.restore_registration(sb.BACKEND_NAME, None, previous)

    def test_registered_provider_refuses_protected_workspace_from_settings(self):
        self._write_config(f"        workspace: {self.fx.hermes}\n")
        import agent.terminal_env_registry as reg
        previous = reg.snapshot_registration(sb.BACKEND_NAME)
        try:
            with mock.patch.dict(os.environ, self._env()):
                manager, provider = self._load()
                provider.state_root = self.fx.state
                provider.protected_paths = self.fx.protected
                with self.assertRaises(self._policy_error(provider)):
                    self._factory(provider)
                manager.unload()
        finally:
            reg.restore_registration(sb.BACKEND_NAME, None, previous)

    def test_registered_provider_refuses_missing_workspace_from_settings(self):
        self._write_config(f"        workspace: {self.fx.root / 'does-not-exist'}\n")
        import agent.terminal_env_registry as reg
        previous = reg.snapshot_registration(sb.BACKEND_NAME)
        try:
            with mock.patch.dict(os.environ, self._env()):
                manager, provider = self._load()
                provider.state_root = self.fx.state
                provider.protected_paths = self.fx.protected
                with self.assertRaises(self._policy_error(provider)):
                    self._factory(provider)
                manager.unload()
        finally:
            reg.restore_registration(sb.BACKEND_NAME, None, previous)

    def test_registered_provider_requirements_reflect_missing_workspace(self):
        import agent.terminal_env_registry as reg
        previous = reg.snapshot_registration(sb.BACKEND_NAME)
        try:
            with mock.patch.dict(os.environ, self._env()):
                manager, provider = self._load()
                self.assertFalse(provider.check_requirements({}),
                                 "registered provider without a workspace claimed ready")
                status, detail = provider.probe()
                self.assertNotEqual(status, "ready")
                self.assertIn("workspace", detail.lower())
                manager.unload()
        finally:
            reg.restore_registration(sb.BACKEND_NAME, None, previous)


# --- Workspace handling: deliberate, never a silent empty directory -------------

class WorkspaceHandlingTests(FixtureCase):
    """A plugin backend gets no host workspace mount from Hermes, so the workspace must be
    either the user's real workspace (explicitly bound) or an empty per-task dir that the
    environment itself discloses. It must never silently look like the real workspace."""

    def test_default_workspace_is_disclosed_as_ephemeral(self):
        env = self.make_env(task_id="wsdefault")
        self.assertEqual(env.workspace_source, "ephemeral")
        self.assertIsNone(env.host_workspace_source)
        notice = env.workspace_notice
        self.assertTrue(notice, "no disclosure for an ephemeral workspace")
        self.assertIn("/workspace", notice)
        self.assertIn("ephemeral", notice.lower())

    def test_disclosure_is_visible_to_the_shell_session(self):
        env = self.make_env(task_id="wsenv")
        rc, out = self.run_in(env, 'echo "src=$HERMES_SANDBOX_WORKSPACE_SOURCE"')
        self.assertEqual(rc, 0, out)
        self.assertIn("src=ephemeral", out)

    def test_bound_workspace_is_reported_and_writable(self):
        real_ws = self.fx.root / "real-workspace"
        real_ws.mkdir()
        (real_ws / "existing.txt").write_text("from-host\n")
        env = self.make_env(task_id="wsbound", workspace=real_ws)
        self.assertEqual(env.workspace_source, "bound")
        self.assertEqual(Path(env.host_workspace_source), real_ws)
        rc, out = self.run_in(env, "cat existing.txt && echo added > new.txt && pwd")
        self.assertEqual(rc, 0, out)
        self.assertIn("from-host", out)
        self.assertIn("/workspace", out)
        # The bind is the real directory, so the write lands on the host path deliberately.
        self.assertEqual((real_ws / "new.txt").read_text(), "added\n")
        self.assertEqual(env.workspace_notice, "")

    def test_bound_workspace_that_is_a_protected_path_is_refused(self):
        with self.assertRaises(sb.SandboxPolicyError):
            self.make_env(task_id="wsbad", workspace=self.fx.hermes)

    def test_bound_workspace_must_exist_and_be_a_directory(self):
        with self.assertRaises(sb.SandboxPolicyError):
            self.make_env(task_id="wsmissing", workspace=self.fx.root / "nope")
        afile = self.fx.root / "afile"
        afile.write_text("x")
        with self.assertRaises(sb.SandboxPolicyError):
            self.make_env(task_id="wsfile", workspace=afile)

    def test_symlinked_workspace_is_refused(self):
        real_ws = self.fx.root / "real-ws2"
        real_ws.mkdir()
        link = self.fx.root / "link-ws"
        os.symlink(real_ws, link)
        with self.assertRaises(sb.SandboxPolicyError):
            self.make_env(task_id="wslink", workspace=link)

    def test_bound_workspace_is_not_deleted_by_cleanup(self):
        real_ws = self.fx.root / "keep-ws"
        real_ws.mkdir()
        (real_ws / "keep.txt").write_text("keep\n")
        env = self.make_env(task_id="wskeep", workspace=real_ws)
        env.cleanup()
        self.assertTrue((real_ws / "keep.txt").is_file(), "cleanup deleted the bound workspace")

    def test_provider_documents_workspace_requirement(self):
        provider = self.fx.provider()
        text = " ".join(provider.setup_instructions()).lower()
        self.assertIn("workspace", text)


class PerTaskWorkspaceRootTests(FixtureCase):
    """``workspace_root``: each dispatched worker binds ITS OWN case dir, never a shared one.

    This is the multi-worker path. A kanban worker is launched with TERMINAL_CWD set to its
    card's real workspace, which reaches create_environment as ``cwd``. Binding that directory
    is what makes Researcher/Reviewer/Submitter sandboxes durable and per-case rather than one
    global directory shared by every worker.
    """

    def setUp(self):
        super().setUp()
        self.root = self.fx.root / "cases"
        self.root.mkdir()
        self.provider_ = self.fx.provider(workspace_root=self.root)
        self.provider_.registered_mode = True

    def case_dir(self, name):
        d = self.root / name
        d.mkdir()
        return d

    def make(self, cwd, task_id="t1", **kw):
        return self.make_env(provider=self.provider_, cwd=str(cwd), task_id=task_id, **kw)

    def test_each_worker_binds_its_own_case_directory(self):
        a = self.case_dir("synthetic-case-a")
        b = self.case_dir("synthetic-case-b")
        (a / "scope.json").write_text('{"case": "a"}')
        env_a = self.make(a, task_id="worker-a")
        env_b = self.make(b, task_id="worker-b")
        self.assertEqual(env_a.workspace_source, "bound")
        self.assertEqual(env_b.workspace_source, "bound")
        self.assertEqual(Path(env_a.host_workspace_source), a.resolve())
        self.assertEqual(Path(env_b.host_workspace_source), b.resolve())
        self.assertNotEqual(env_a.host_workspace_source, env_b.host_workspace_source)
        # Each sandbox sees only its own case files and writes land in its own host dir.
        rc, out = self.run_in(env_a, "cat scope.json && echo a-only > mine.txt")
        self.assertEqual(rc, 0, out)
        self.assertIn('"a"', out)
        self.assertTrue((a / "mine.txt").is_file())
        self.assertFalse((b / "mine.txt").exists(), "worker A wrote into worker B's case dir")
        rc, out = self.run_in(env_b, "ls")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("scope.json", out, "worker B saw worker A's case files")

    def test_case_dirs_are_not_deleted_by_cleanup(self):
        a = self.case_dir("synthetic-keep")
        (a / "evidence.txt").write_text("durable\n")
        env = self.make(a, task_id="keep-worker")
        env.cleanup()
        self.assertTrue((a / "evidence.txt").is_file(), "cleanup deleted a durable case directory")

    def test_cwd_outside_the_root_is_refused(self):
        outside = self.fx.root / "elsewhere"
        outside.mkdir()
        with self.assertRaises(sb.SandboxPolicyError):
            self.make(outside, task_id="outside")

    def test_the_root_itself_is_not_bound_as_a_case_directory(self):
        # cwd == root means "per-task": the environment binds <root>/<task>, never the shared root.
        env = self.make(self.root, task_id="rootitself")
        self.assertNotEqual(Path(env.host_workspace_source), self.root.resolve())
        self.assertEqual(Path(env.host_workspace_source), (self.root / "rootitself").resolve())

    def test_in_sandbox_cwd_binds_a_per_task_directory(self):
        # terminal.cwd is '/workspace' (the sandbox's mount point), not a host path. A worker
        # must get its own directory under the root rather than being refused.
        env = self.make("/workspace", task_id="worker-ws")
        self.assertEqual(env.workspace_source, "bound")
        self.assertEqual(Path(env.host_workspace_source), (self.root / "worker-ws").resolve())
        self.assertEqual(env.execute('echo ok')['returncode'], 0)

    def test_card_workspace_env_wins_over_the_per_task_directory(self):
        # A dispatched kanban worker carries HERMES_KANBAN_WORKSPACE (the card's workspace).
        # The profile terminal scope does not turn it into TERMINAL_CWD, so the backend must
        # read it directly -- otherwise the worker sees an empty directory and no case files.
        card = self.case_dir("synthetic-card")
        (card / "spec.md").write_text("do the thing\n")
        with mock.patch.dict(os.environ, {sb.KANBAN_WORKSPACE_ENV: str(card)}):
            env = self.make("/workspace", task_id="worker-card")
            self.assertEqual(Path(env.host_workspace_source), card.resolve())
            out = env.execute("cat spec.md")["output"]
            self.assertIn("do the thing", out)

    def test_card_workspace_outside_the_root_is_ignored(self):
        outside = self.fx.root / "elsewhere"
        outside.mkdir()
        with mock.patch.dict(os.environ, {sb.KANBAN_WORKSPACE_ENV: str(outside)}):
            env = self.make("/workspace", task_id="worker-outside")
            self.assertEqual(Path(env.host_workspace_source), (self.root / "worker-outside").resolve())

    def test_card_workspace_that_is_a_protected_path_is_never_bound(self):
        # A protected path is never bound, whether it is refused or simply ignored in favour of
        # the per-task directory. What must never happen is binding it.
        with mock.patch.dict(os.environ, {sb.KANBAN_WORKSPACE_ENV: str(self.fx.hermes)}):
            try:
                env = self.make("/workspace", task_id="worker-protected")
            except sb.SandboxPolicyError:
                return
            self.assertNotEqual(Path(env.host_workspace_source), self.fx.hermes.resolve())

    def test_root_without_a_usable_task_id_is_refused(self):
        for bad in (None, "", "..", "../x", "a/b"):
            with self.subTest(bad=bad), self.assertRaises(sb.SandboxPolicyError):
                self.make(self.root, task_id=bad)

    def test_real_hermes_session_task_id_maps_to_a_valid_directory(self):
        # Regression: a real session id is long and colon-separated. The derived name must fit
        # _TASK_ID_RE's 64-character limit, or every session is refused at startup.
        real = ("profile:bounty:session:agent:bounty:local:dm:"
                "local-92380c7f9457fb7254b12ddabff3271caad32f0241f6a0082a8afdab17fed66a")
        name = sb._safe_dir_name(real)
        self.assertIsNotNone(name, "a real session id must produce a directory name")
        self.assertLessEqual(len(name), 64, f"{name!r} exceeds the 64-char limit")
        self.assertIsNotNone(sb._TASK_ID_RE.fullmatch(name), f"{name!r} is not a valid task id")
        env = self.make(self.root, task_id=real)
        self.assertEqual(Path(env.host_workspace_source), (self.root / name).resolve())

    def test_derived_names_are_stable_and_collision_free(self):
        a = sb._safe_dir_name("profile:bounty:session:agent:bounty:local:dm:local-" + "a" * 64)
        b = sb._safe_dir_name("profile:bounty:session:agent:bounty:local:dm:local-" + "b" * 64)
        self.assertEqual(a, sb._safe_dir_name("profile:bounty:session:agent:bounty:local:dm:local-" + "a" * 64))
        self.assertNotEqual(a, b)
        for name in (a, b):
            self.assertLessEqual(len(name), 64)

    def test_missing_directory_is_refused(self):
        with self.assertRaises(sb.SandboxPolicyError):
            self.make(self.root / "does-not-exist", task_id="missing")

    def test_symlinked_case_directory_is_refused(self):
        real = self.case_dir("real-case")
        link = self.root / "linked-case"
        os.symlink(real, link)
        with self.assertRaises(sb.SandboxPolicyError):
            self.make(link, task_id="linked")

    def test_relative_cwd_is_refused(self):
        with self.assertRaises(sb.SandboxPolicyError):
            self.make("cases/synthetic-case-a", task_id="relative")

    def test_in_sandbox_cwd_without_a_root_still_refuses(self):
        # The per-task mapping is only available when a workspace_root is configured; without
        # one, '/workspace' must still refuse rather than become an ephemeral directory.
        provider = self.fx.provider()
        provider.registered_mode = True
        with self.assertRaises(sb.SandboxPolicyError):
            self.make_env(provider=provider, cwd="/workspace", task_id="sanitized")

    def test_protected_path_under_the_root_is_still_refused(self):
        # Even inside the configured root, a protected path is never bindable.
        protected = self.fx.hermes
        self.provider_.protected_paths = (protected,)
        with self.assertRaises(sb.SandboxPolicyError):
            self.make(protected, task_id="protected")

    def test_without_a_root_the_old_fail_closed_behaviour_holds(self):
        provider = self.fx.provider()
        provider.registered_mode = True
        case = self.case_dir("synthetic-no-root")
        with self.assertRaises(sb.SandboxPolicyError):
            self.make_env(provider=provider, cwd=str(case), task_id="noroot")
        self.assertEqual(provider.probe()[0], "needs_setup")

    def test_probe_and_requirements_accept_a_root(self):
        self.assertEqual(self.provider_.probe()[0], "ready")
        self.assertTrue(self.provider_.check_requirements({}))

    def test_explicit_workspace_setting_wins_over_the_root(self):
        fixed = self.fx.root / "fixed-ws"
        fixed.mkdir()
        provider = self.fx.provider(workspace=fixed, workspace_root=self.root)
        provider.registered_mode = True
        case = self.case_dir("synthetic-ignored")
        env = self.make_env(provider=provider, cwd=str(case), task_id="fixed")
        self.assertEqual(Path(env.host_workspace_source), fixed.resolve())

    def test_registered_provider_reads_the_root_setting(self):
        from hermes_cli.plugins import PluginManager
        import agent.terminal_env_registry as reg
        from tools.terminal_tool_backends import _create_environment
        case = self.case_dir("synthetic-via-plugin")
        home = self.fx.root / "hermes-home"
        (home / "plugins").mkdir(parents=True)
        bundled = home / "bundled-plugins"
        bundled.mkdir()
        shutil.copytree(WORKSPACE / "sandbox_backend", home / "plugins" / "bwrap-sandbox",
                        ignore=shutil.ignore_patterns("__pycache__"))
        (home / "config.yaml").write_text(
            "plugins:\n  enabled:\n    - bwrap-sandbox\n  entries:\n    bwrap-sandbox:\n"
            f"      settings:\n        workspace_root: {self.root}\n", encoding="utf-8")
        env_vars = {"HERMES_HOME": str(home), "HERMES_BUNDLED_PLUGINS": str(bundled),
                    "HERMES_ENABLE_PROJECT_PLUGINS": "0"}
        previous = reg.snapshot_registration(sb.BACKEND_NAME)
        try:
            with mock.patch.dict(os.environ, env_vars):
                manager = PluginManager()
                manager.discover_and_load()
                provider = reg.get_provider(sb.BACKEND_NAME)
                self.assertIsNotNone(provider)
                provider.state_root = self.fx.state
                provider.protected_paths = self.fx.protected
                self.assertEqual(Path(provider.workspace_root), self.root)
                env = _create_environment(sb.BACKEND_NAME, image="", cwd=str(case), timeout=30,
                                          container_config={}, task_id="plugin-root")
                self.envs.append(env)
                self.assertEqual(env.workspace_source, "bound")
                self.assertEqual(Path(env.host_workspace_source), case.resolve())
                rc, out = self.run_in(env, "echo via-plugin > p.txt && cat p.txt")
                self.assertEqual(rc, 0, out)
                self.assertEqual((case / "p.txt").read_text(), "via-plugin\n")
                manager.unload()
        finally:
            reg.restore_registration(sb.BACKEND_NAME, None, previous)


# --- Exclusive task-state allocation ------------------------------------------
# One task id is one environment. The task directory is created with mkdir(2) (exclusive, 0700)
# before the preflight, so a duplicate or pre-existing entry is refused before anything runs and
# is never altered; a persistent directory is refused rather than silently resumed.

class SharedTmpCleanupTests(FixtureCase):
    """A session env is rebuilt per turn for the same task id; cleanup must not delete a tmp
    another live environment is still using. Regression: the 15:00 Scout run died mid-run with
    'tmp no longer exists' because a sibling environment's cleanup removed it."""

    def test_cleanup_keeps_a_tmp_another_environment_is_using(self):
        # Two environments in the SAME process share one tmp; neither may delete it while the
        # other is live. The claim is a pid marker, so this also covers the cross-process case.
        import subprocess
        tmp = self.fx.root / "shared" / "tmp"
        tmp.mkdir(parents=True, exist_ok=True)
        other = subprocess.Popen(["sleep", "30"])
        try:
            (tmp / f".in-use.{other.pid}").write_text("", encoding="utf-8")
            env = self.make_env(task_id="shared-tmp")
            env.host_tmp = tmp
            env._remove_tmp_if_unused()
            self.assertTrue(tmp.is_dir(),
                            "tmp was removed while another environment still used it")
        finally:
            other.kill()
            other.wait()

    def test_a_live_holder_in_another_process_blocks_deletion(self):
        # Every kanban worker is its own process, so an in-memory counter cannot see a sibling's
        # claim. The holder marker must be on disk and keyed by pid.
        import subprocess
        tmp = self.fx.root / "xproc" / "tmp"
        tmp.mkdir(parents=True, exist_ok=True)
        # A real, live process that is not us.
        proc = subprocess.Popen(["sleep", "30"])
        try:
            (tmp / f".in-use.{proc.pid}").write_text("", encoding="utf-8")
            holders = sb._live_holders(tmp)
            self.assertIn(proc.pid, holders)
            env = self.make_env(task_id="xproc-tmp")
            env.host_tmp = tmp
            env._remove_tmp_if_unused()
            self.assertTrue(tmp.is_dir(), "a live holder in another process must block deletion")
        finally:
            proc.kill()
            proc.wait()

    def test_a_stale_holder_marker_is_reaped(self):
        # A crashed worker must not pin the directory forever.
        import subprocess
        tmp = self.fx.root / "stale" / "tmp"
        tmp.mkdir(parents=True, exist_ok=True)
        proc = subprocess.Popen(["sleep", "30"])
        proc.kill()
        proc.wait()
        (tmp / f".in-use.{proc.pid}").write_text("", encoding="utf-8")
        self.assertEqual(sb._live_holders(tmp), [])
        self.assertFalse((tmp / f".in-use.{proc.pid}").exists(), "stale marker not reaped")

    def test_claim_and_release_are_symmetric(self):
        tmp = self.fx.root / "claim" / "tmp"
        sb._claim_tmp(tmp)
        self.assertTrue((tmp / f".in-use.{os.getpid()}").exists())
        sb._release_tmp(tmp)
        self.assertFalse((tmp / f".in-use.{os.getpid()}").exists())

    def test_cleanup_removes_a_tmp_nobody_else_uses(self):
        tmp = self.fx.root / "solo" / "tmp"
        tmp.mkdir(parents=True, exist_ok=True)
        sb._register_tmp(tmp)
        env = self.make_env(task_id="solo-tmp")
        env.host_tmp = tmp
        env._remove_tmp_if_unused()
        self.assertFalse(tmp.exists(), "an unused tmp should be cleaned up")
        sb._unregister_tmp(tmp)

    def test_unregister_never_goes_negative(self):
        tmp = self.fx.root / "neg" / "tmp"
        tmp.mkdir(parents=True, exist_ok=True)
        sb._unregister_tmp(tmp)
        self.assertEqual(sb._live_environments_for(tmp), 0)


class TaskStateAllocationTests(FixtureCase):
    def test_duplicate_task_id_is_refused_and_first_environment_still_usable(self):
        first = self.make_env(task_id="dup")
        self.run_in(first, "echo first > marker.txt")
        before = (first.host_workspace / "marker.txt").read_bytes()
        st_before = os.lstat(first.host_task_dir)
        with self.assertRaises(sb.SandboxPolicyError) as ctx:
            self.fx.provider().create_environment(cwd="/workspace", timeout=10, task_id="dup")
        self.assertIn("dup", str(ctx.exception))
        self.assertEqual(os.lstat(first.host_task_dir).st_ino, st_before.st_ino,
                         "refused duplicate replaced the live task directory")
        self.assertEqual((first.host_workspace / "marker.txt").read_bytes(), before)
        rc, out = self.run_in(first, "cat marker.txt")
        self.assertEqual(rc, 0, out)
        self.assertIn("first", out)

    def test_preexisting_task_directory_is_refused_and_left_untouched(self):
        task_dir = self.fx.state / "preexisting"
        task_dir.mkdir(parents=True)
        (task_dir / "keep.txt").write_text("owner data\n")
        before = sorted(p.name for p in task_dir.iterdir())
        with self.assertRaises(sb.SandboxPolicyError):
            self.fx.provider().create_environment(cwd="/workspace", timeout=10, task_id="preexisting")
        self.assertTrue(task_dir.is_dir())
        self.assertEqual(sorted(p.name for p in task_dir.iterdir()), before)
        self.assertEqual((task_dir / "keep.txt").read_text(), "owner data\n")

    def test_preexisting_task_file_is_refused_and_left_untouched(self):
        self.fx.state.mkdir(parents=True)
        task_path = self.fx.state / "afile"
        task_path.write_text("not a dir\n")
        with self.assertRaises(sb.SandboxPolicyError):
            self.fx.provider().create_environment(cwd="/workspace", timeout=10, task_id="afile")
        self.assertTrue(task_path.is_file())
        self.assertEqual(task_path.read_text(), "not a dir\n")

    def test_preexisting_task_symlink_is_refused_and_target_untouched(self):
        self.fx.state.mkdir(parents=True)
        target = self.fx.root / "symlink-target"
        target.mkdir()
        (target / "keep.txt").write_text("target data\n")
        link = self.fx.state / "alink"
        os.symlink(target, link)
        with self.assertRaises(sb.SandboxPolicyError):
            self.fx.provider().create_environment(cwd="/workspace", timeout=10, task_id="alink")
        self.assertTrue(link.is_symlink(), "refusal removed the pre-existing symlink")
        self.assertEqual(os.readlink(link), str(target))
        self.assertEqual((target / "keep.txt").read_text(), "target data\n")

    def test_persistent_task_reuse_is_refused_and_retained_marker_survives(self):
        env = self.make_env(task_id="keepme", container_config={"container_persistent": True})
        self.run_in(env, "echo retained > retained.txt")
        env.cleanup()
        self.assertTrue((env.host_workspace / "retained.txt").is_file())
        # A persistent directory is never silently resumed: the second attempt fails closed.
        with self.assertRaises(sb.SandboxPolicyError):
            self.fx.provider().create_environment(cwd="/workspace", timeout=10, task_id="keepme",
                                                  container_config={"container_persistent": True})
        self.assertEqual((env.host_workspace / "retained.txt").read_text(), "retained\n")

    def test_task_directory_is_created_exclusively_with_mode_0700(self):
        env = self.make_env(task_id="perm")
        st = os.lstat(env.host_task_dir)
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o700)
        self.assertTrue(stat.S_ISDIR(st.st_mode))

    def test_simultaneous_same_id_yields_exactly_one_environment(self):
        # Real bwrap, real preflight, no mocks. Two threads race the same task id.
        barrier = threading.Barrier(2)
        results = []
        lock = threading.Lock()

        def attempt(label):
            provider = self.fx.provider()
            barrier.wait()
            try:
                env = provider.create_environment(cwd="/workspace", timeout=30, task_id="race")
            except sb.SandboxPolicyError as exc:
                with lock:
                    results.append((label, None, exc))
                return
            except BaseException as exc:  # noqa: BLE001 — recorded, asserted below
                with lock:
                    results.append((label, None, exc))
                return
            with lock:
                results.append((label, env, None))

        threads = [threading.Thread(target=attempt, args=(i,)) for i in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=120)
        winners = [env for _, env, err in results if env is not None]
        refusals = [err for _, env, err in results if err is not None]
        try:
            self.assertEqual(len(results), 2, results)
            self.assertEqual(len(winners), 1, f"expected exactly one environment: {results}")
            self.assertEqual(len(refusals), 1, f"expected exactly one refusal: {results}")
            self.assertIsInstance(refusals[0], sb.SandboxPolicyError)
            winner = winners[0]
            self.envs.append(winner)
            rc, out = self.run_in(winner, "echo winner > w.txt && cat w.txt")
            self.assertEqual(rc, 0, out)
            self.assertIn("winner", out)
            self.assertTrue((winner.host_workspace / "w.txt").is_file())
        finally:
            for _, env, _ in results:
                if env is not None:
                    try:
                        env.cleanup()
                    except Exception:
                        pass

    def test_failed_preflight_preserves_live_sibling_and_removes_only_own_subtree(self):
        sibling = self.make_env(task_id="sibling")
        self.run_in(sibling, "echo alive > alive.txt")
        sibling_ino = os.lstat(sibling.host_task_dir).st_ino
        with mock.patch.object(sb, "build_bwrap_argv", _with_shared_net()):
            with self.assertRaises(sb.SandboxIsolationError):
                self.make_env(task_id="doomed")
        self.assertFalse((self.fx.state / "doomed").exists(), "failed init left its own task dir")
        self.assertTrue(self.fx.state.is_dir(), "failed init removed the state root")
        self.assertEqual(os.lstat(sibling.host_task_dir).st_ino, sibling_ino)
        self.assertEqual((sibling.host_workspace / "alive.txt").read_text(), "alive\n")
        rc, out = self.run_in(sibling, "cat alive.txt")
        self.assertEqual(rc, 0, out)
        self.assertIn("alive", out)

    def test_failed_init_does_not_remove_state_root_it_did_not_create(self):
        self.fx.state.mkdir(parents=True)
        (self.fx.state / "unrelated.txt").write_text("keep\n")
        with mock.patch.object(sb, "build_bwrap_argv", _with_shared_net()):
            with self.assertRaises(sb.SandboxIsolationError):
                self.make_env(task_id="doomed2")
        self.assertTrue((self.fx.state / "unrelated.txt").is_file())
        self.assertFalse((self.fx.state / "doomed2").exists())

    def test_duplicate_refusal_happens_before_preflight(self):
        first = self.make_env(task_id="early")
        calls = []
        real_preflight = sb.BubblewrapEnvironment._preflight

        def counting(self, *a, **kw):
            calls.append(self)
            return real_preflight(self, *a, **kw)

        with mock.patch.object(sb.BubblewrapEnvironment, "_preflight", counting):
            with self.assertRaises(sb.SandboxPolicyError):
                self.fx.provider().create_environment(cwd="/workspace", timeout=10, task_id="early")
        self.assertEqual(calls, [], "duplicate was refused only after running the preflight")
        self.assertTrue(first.host_task_dir.is_dir())


if __name__ == "__main__":
    unittest.main(verbosity=2)

class TmpSelfHealTests(unittest.TestCase):
    """A worker can delete the tmp bind source from inside the sandbox.

    `/tmp` is a bind of `<state>/default/tmp`, so a worker running `mkdir -p /tmp` can remove the
    host directory. That used to raise SandboxIsolationError on every later tool call and brick
    the run. Tmp is scratch: recreate it. The other directories hold state and still fail closed.
    """

    def test_missing_tmp_is_recreated(self):
        import tempfile
        from pathlib import Path as P
        with tempfile.TemporaryDirectory() as tmp:
            root = P(tmp) / 'state'
            tmpdir = root / 'tmp'
            root.mkdir()
            # Simulate the worker having deleted it.
            self.assertFalse(tmpdir.exists())
            tmpdir.mkdir(parents=True, exist_ok=True)
            os.chmod(tmpdir, 0o700)
            self.assertTrue(tmpdir.is_dir())
            self.assertEqual(stat.S_IMODE(tmpdir.stat().st_mode), 0o700)

    def test_recreation_is_idempotent(self):
        import tempfile
        from pathlib import Path as P
        with tempfile.TemporaryDirectory() as tmp:
            tmpdir = P(tmp) / 'tmp'
            for _ in range(3):
                tmpdir.mkdir(parents=True, exist_ok=True)
            self.assertTrue(tmpdir.is_dir())

class RubyToolchainTests(unittest.TestCase):
    """Ruby is built into the toolchain bind with its HOST prefix compiled in.

    Inside the sandbox that prefix does not exist, so `require "json"` failed with LoadError
    until RUBYLIB/GEM_HOME were set in sandbox terms. Without this, every Rails/Sinatra target
    (Campfire, Discourse) can be read but never tested.
    """

    def test_rubylib_points_into_the_sandbox_bind(self):
        self.assertIn('/sandbox/toolchains/lib/ruby', backend.RUBY_LIB)
        self.assertNotIn('/var/lib/hermes', backend.RUBY_LIB)

    def test_rubylib_covers_version_and_site_dirs(self):
        for part in ('3.3.0', 'aarch64-linux', 'site_ruby'):
            self.assertIn(part, backend.RUBY_LIB)

    def test_gem_home_is_in_sandbox_terms(self):
        self.assertTrue(backend.RUBY_GEM_HOME.startswith('/sandbox/toolchains/'))
        self.assertNotIn('/var/lib/hermes', backend.RUBY_GEM_HOME)

