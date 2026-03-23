#!/usr/bin/env python3
"""
plex_harasser: Randomly disconnect targeted users' Plex streams.
"""

import argparse
import atexit
import logging
import random
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import yaml
from plexapi.server import PlexServer
from plexapi.exceptions import PlexApiException, Unauthorized

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger(__name__)


DISCONNECT_NOTIFY = "notify"       # session/terminate — shows dialog to user
DISCONNECT_SILENT = "silent"       # kills transcode silently; iptables for direct play
DISCONNECT_IPTABLES = "iptables"   # iptables-only, works for both transcode and direct play

# Tracks (ip, ssh_target) tuples for all active iptables blocks so they can be
# flushed on exit even if the timed unblock thread hasn't fired yet.
_active_blocks: set[tuple[str, str | None]] = set()
_active_blocks_lock = threading.Lock()


def flush_iptables_blocks() -> None:
    """Remove all active iptables blocks. Registered with atexit so it runs on any clean exit."""
    with _active_blocks_lock:
        blocks = set(_active_blocks)

    if not blocks:
        return

    log.info("Flushing %d active iptables block(s) before exit...", len(blocks))
    for ip, ssh_target in blocks:
        try:
            _run_iptables(["-D", "INPUT", "-s", ip, "-j", "DROP"], ssh_target)
            log.info("Unblocked %s.", ip)
            with _active_blocks_lock:
                _active_blocks.discard((ip, ssh_target))
        except subprocess.CalledProcessError as exc:
            log.warning("Failed to unblock %s on exit: %s", ip, exc.stderr.decode().strip())
        except Exception as exc:
            log.warning("Failed to unblock %s on exit: %s", ip, exc)


@dataclass
class HarassmentConfig:
    targets: list[str]
    poll_interval: int
    initial_delay_min: int
    initial_delay_max: int
    reconnect_delay_min: int
    reconnect_delay_max: int
    stop_reason: str
    disconnect_method: str
    iptables_block_seconds: int
    iptables_ssh_target: Optional[str]


@dataclass
class SessionState:
    """Tracks the harassment state for a single targeted user."""
    username: str
    # Scheduled time (monotonic) to kill the session; None = not yet scheduled
    kill_at: Optional[float] = None
    # True while we're waiting on a reconnect timer (vs. initial detection)
    waiting_for_reconnect: bool = False


def load_config(path: Path) -> tuple[dict, HarassmentConfig]:
    with open(path) as f:
        raw = yaml.safe_load(f)

    plex_cfg = raw["plex"]
    h = raw["harassment"]

    targets = [u.lower() for u in h.get("targets", [])]
    if not targets:
        log.warning("No target users configured — nothing to do.")

    method = h.get("disconnect_method", DISCONNECT_SILENT)
    if method not in (DISCONNECT_NOTIFY, DISCONNECT_SILENT, DISCONNECT_IPTABLES):
        raise ValueError(f"Invalid disconnect_method '{method}'. Must be: notify, silent, iptables")

    return plex_cfg, HarassmentConfig(
        targets=targets,
        poll_interval=int(h.get("poll_interval", 10)),
        initial_delay_min=int(h.get("initial_delay_min", 30)),
        initial_delay_max=int(h.get("initial_delay_max", 120)),
        reconnect_delay_min=int(h.get("reconnect_delay_min", 15)),
        reconnect_delay_max=int(h.get("reconnect_delay_max", 90)),
        stop_reason=h.get("stop_reason", "Stream interrupted."),
        disconnect_method=method,
        iptables_block_seconds=int(h.get("iptables_block_seconds", 10)),
        iptables_ssh_target=h.get("iptables_ssh_target", None),
    )


def _kill_via_transcode(server: PlexServer, session) -> bool:
    """DELETE the transcode session so the client's buffer runs dry silently.
    Returns True if a transcode session existed and was killed."""
    ts = session.transcodeSession
    if ts is None:
        return False
    log.debug("Deleting transcode session %s", ts.key)
    server.query(ts.key, method=server._session.delete)
    return True


def _run_iptables(cmd_args: list[str], ssh_target: str | None) -> subprocess.CompletedProcess:
    """Run an iptables command locally or over SSH."""
    if ssh_target:
        return subprocess.run(
            ["ssh", ssh_target, "sudo", "iptables"] + cmd_args,
            check=True, capture_output=True,
        )
    return subprocess.run(
        ["iptables"] + cmd_args,
        check=True, capture_output=True,
    )


def _kill_via_iptables(session, block_seconds: int, ssh_target: str | None) -> bool:
    """Temporarily DROP packets from the client IP using iptables.
    If ssh_target is set (e.g. 'user@plex-host'), runs the command over SSH.
    Returns True if successful."""
    try:
        ip = session.player.address
    except AttributeError:
        log.warning("Could not determine client IP — iptables kill skipped.")
        return False

    if not ip:
        log.warning("Client IP is empty — iptables kill skipped.")
        return False

    location = f"via SSH ({ssh_target})" if ssh_target else "locally"
    log.info("Blocking %s for %ds via iptables %s.", ip, block_seconds, location)

    rule = ["-I", "INPUT", "-s", ip, "-j", "DROP"]
    try:
        _run_iptables(rule, ssh_target)
    except subprocess.CalledProcessError as exc:
        log.warning("iptables INSERT failed: %s", exc.stderr.decode().strip())
        return False
    except FileNotFoundError:
        log.warning("ssh/iptables not found — is it installed and on PATH?")
        return False

    with _active_blocks_lock:
        _active_blocks.add((ip, ssh_target))

    # Schedule removal in a background thread so the main loop isn't blocked.
    # Non-daemon so it completes even during shutdown (atexit also covers the early-exit case).
    def _unblock():
        time.sleep(block_seconds)
        try:
            _run_iptables(["-D", "INPUT", "-s", ip, "-j", "DROP"], ssh_target)
            log.info("Unblocked %s.", ip)
        except subprocess.CalledProcessError as exc:
            log.warning("iptables DELETE failed: %s", exc.stderr.decode().strip())
        finally:
            with _active_blocks_lock:
                _active_blocks.discard((ip, ssh_target))

    threading.Thread(target=_unblock, daemon=False).start()
    return True


def disconnect_session(server: PlexServer, session, cfg: HarassmentConfig, username: str) -> None:
    """Disconnect a session using the configured method."""
    method = cfg.disconnect_method

    if method == DISCONNECT_NOTIFY:
        log.info("[%s] Stopping stream with dialog. Reason: %s", username, cfg.stop_reason)
        session.stop(reason=cfg.stop_reason)
        log.info("[%s] Stream stopped (notify).", username)
        return

    if method == DISCONNECT_IPTABLES:
        if not _kill_via_iptables(session, cfg.iptables_block_seconds, cfg.iptables_ssh_target):
            log.warning("[%s] iptables kill failed — falling back to notify.", username)
            session.stop(reason=cfg.stop_reason)
        else:
            log.info("[%s] Stream disrupted via iptables.", username)
        return

    # DISCONNECT_SILENT: try transcode kill first, then iptables, then notify
    if _kill_via_transcode(server, session):
        log.info("[%s] Transcode session killed silently.", username)
    else:
        log.info("[%s] Direct play detected — attempting iptables.", username)
        if not _kill_via_iptables(session, cfg.iptables_block_seconds, cfg.iptables_ssh_target):
            log.warning("[%s] iptables unavailable — falling back to notify.", username)
            session.stop(reason=cfg.stop_reason)
        else:
            log.info("[%s] Stream disrupted via iptables.", username)


def connect_to_plex(url: str, token: str) -> PlexServer:
    log.info("Connecting to Plex at %s ...", url)
    server = PlexServer(url, token)
    log.info("Connected: %s (version %s)", server.friendlyName, server.version)
    return server


def schedule_kill(state: SessionState, cfg: HarassmentConfig) -> None:
    """Assign a random future kill time to the session state."""
    if state.waiting_for_reconnect:
        delay = random.randint(cfg.reconnect_delay_min, cfg.reconnect_delay_max)
        label = "reconnect"
    else:
        delay = random.randint(cfg.initial_delay_min, cfg.initial_delay_max)
        label = "initial"

    state.kill_at = time.monotonic() + delay
    log.info(
        "[%s] Scheduling %s disconnect in %ds (at T+%.0fs)",
        state.username, label, delay, state.kill_at - time.monotonic(),
    )


def run(server: PlexServer, cfg: HarassmentConfig) -> None:
    # username (lowered) -> SessionState
    tracked: dict[str, SessionState] = {}

    def handle_signal(sig, _frame):
        log.info("Received signal %s, shutting down.", signal.Signals(sig).name)
        sys.exit(0)

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

    log.info("Watching for targets: %s", ", ".join(cfg.targets))
    log.info("Poll interval: %ds", cfg.poll_interval)

    while True:
        try:
            sessions = server.sessions()
        except (PlexApiException, ConnectionError, OSError) as exc:
            log.warning("Failed to fetch sessions: %s — retrying in %ds", exc, cfg.poll_interval)
            time.sleep(cfg.poll_interval)
            continue

        # Map username -> active session object
        active: dict[str, object] = {}
        for session in sessions:
            username = (session._username or "").lower()
            if username in cfg.targets:
                active[username] = session

        now = time.monotonic()

        # Detect new targets or reconnects
        for username, session in active.items():
            if username not in tracked:
                log.info("[%s] Target started playing — scheduling initial disconnect.", username)
                state = SessionState(username=username)
                schedule_kill(state, cfg)
                tracked[username] = state
            elif tracked[username].kill_at is None:
                # Already known but no kill scheduled — they reconnected after a prior kill
                log.info("[%s] Target reconnected — scheduling disconnect.", username)
                schedule_kill(tracked[username], cfg)

        # Detect targets that stopped (disconnected or finished)
        gone = [u for u in tracked if u not in active]
        for username in gone:
            state = tracked[username]
            if state.kill_at is not None:
                # They disconnected before we could kill them — maybe we already did.
                log.info("[%s] Session ended. Will re-arm if they reconnect.", username)
                # Mark as waiting for reconnect so next session gets a shorter delay
                state.waiting_for_reconnect = True
                state.kill_at = None
            # Keep state so we know it's a reconnect next time

        # Fire kills for sessions whose timer has expired
        for username, session in list(active.items()):
            state = tracked[username]
            if state.kill_at is not None and now >= state.kill_at:
                try:
                    disconnect_session(server, session, cfg, username)
                except (PlexApiException, AttributeError) as exc:
                    log.warning("[%s] Failed to disconnect stream: %s", username, exc)

                # Arm reconnect timer
                state.kill_at = None
                state.waiting_for_reconnect = True

        time.sleep(cfg.poll_interval)


def main() -> None:
    parser = argparse.ArgumentParser(description="Passive-aggressively disconnect Plex users.")
    parser.add_argument(
        "-c", "--config",
        default="config.yaml",
        help="Path to config file (default: config.yaml)",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable debug logging",
    )
    parser.add_argument(
        "--test",
        action="store_true",
        help="Test mode: override delays to 5-15s initial and 3-8s reconnect for faster iteration",
    )
    args = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    config_path = Path(args.config)
    if not config_path.exists():
        log.error("Config file not found: %s", config_path)
        sys.exit(1)

    plex_cfg, harassment_cfg = load_config(config_path)

    if args.test:
        harassment_cfg.initial_delay_min = 5
        harassment_cfg.initial_delay_max = 15
        harassment_cfg.reconnect_delay_min = 3
        harassment_cfg.reconnect_delay_max = 8
        log.warning(
            "TEST MODE: delays overridden — initial %d-%ds, reconnect %d-%ds",
            harassment_cfg.initial_delay_min, harassment_cfg.initial_delay_max,
            harassment_cfg.reconnect_delay_min, harassment_cfg.reconnect_delay_max,
        )

    atexit.register(flush_iptables_blocks)

    try:
        server = connect_to_plex(plex_cfg["url"], plex_cfg["token"])
    except Unauthorized:
        log.error("Authentication failed — check your Plex token.")
        sys.exit(1)
    except Exception as exc:
        log.error("Could not connect to Plex: %s", exc)
        sys.exit(1)

    run(server, harassment_cfg)


if __name__ == "__main__":
    main()
