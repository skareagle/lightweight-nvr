"""Typer CLI for configuring, running, verifying, and managing the local NVR."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from nvr.config import (
    CameraConfig,
    NVRConfig,
    SecurityConfig,
    StorageConfig,
    WebConfig,
    ensure_secure_dir,
    load_config,
    save_config,
)
from nvr.crypto import (
    SecretsVault,
    derive_integrity_key,
    generate_master_key,
    hash_password,
    load_master_key,
    save_master_key,
)
from nvr.db import Database
from nvr.logging_utils import configure_logging, get_scrub_filter
from nvr.recorder import probe_rtsp_camera
from nvr.retention import RetentionManager
from nvr.service import NVRService
from nvr.tls import generate_self_signed_cert
from nvr.verify import export_segment, verify_integrity

app = typer.Typer(help="Barebones security-focused local RTSP NVR", no_args_is_help=True)
camera_app = typer.Typer(help="Manage RTSP cameras", no_args_is_help=True)
secret_app = typer.Typer(help="Manage encrypted RTSP credentials", no_args_is_help=True)
user_app = typer.Typer(help="Manage local Web UI admin users", no_args_is_help=True)

app.add_typer(camera_app, name="camera")
app.add_typer(secret_app, name="secret")
app.add_typer(user_app, name="user")

console = Console()


def _resolve_config_path(ctx: typer.Context) -> Path:
    cfg_path: Optional[Path] = ctx.obj.get("config_path") if ctx.obj else None
    if cfg_path is not None:
        return cfg_path
    env_cfg = os.environ.get("NVR_CONFIG")
    if env_cfg:
        return Path(env_cfg)
    return Path("config.toml")


def _open_runtime(ctx: typer.Context) -> tuple[Path, NVRConfig, bytes, Database, SecretsVault]:
    cfg_path = _resolve_config_path(ctx)
    if not cfg_path.exists():
        console.print(f"[red]Config file not found:[/red] {cfg_path}")
        raise typer.Exit(code=1)
    cfg = load_config(cfg_path)
    configure_logging(cfg.log_level)
    master_key = load_master_key(cfg.resolved_master_key_file)
    db = Database(cfg.resolved_db_path, derive_integrity_key(master_key))
    vault = SecretsVault(cfg.resolved_secrets_file, master_key)
    return cfg_path, cfg, master_key, db, vault


def _fmt_bytes(num: int) -> str:
    if num < 1024:
        return f"{num} B"
    if num < 1024**2:
        return f"{num / 1024:.1f} KiB"
    if num < 1024**3:
        return f"{num / (1024**2):.1f} MiB"
    return f"{num / (1024**3):.2f} GiB"


@app.callback()
def main_callback(
    ctx: typer.Context,
    config: Optional[Path] = typer.Option(
        None,
        "--config",
        "-c",
        help="Path to NVR TOML config file (or set NVR_CONFIG).",
    ),
) -> None:
    ctx.ensure_object(dict)
    ctx.obj["config_path"] = config


@app.command()
def init(
    ctx: typer.Context,
    data_dir: Path = typer.Option(Path("./nvr-data"), "--data-dir", help="Data directory for keys, DB, and recordings."),
    no_tls: bool = typer.Option(False, "--no-tls", help="Disable HTTPS TLS on local web server."),
    admin_user: str = typer.Option("admin", "--admin-user", help="Initial Web UI admin username."),
    admin_password_env: Optional[str] = typer.Option(
        None,
        "--admin-password-env",
        help="Environment variable containing the initial admin password.",
    ),
) -> None:
    """Initialize NVR directory, master key, TLS cert, SQLite DB, admin user, and config.toml."""
    resolved_data = data_dir.resolve()
    ensure_secure_dir(resolved_data)
    ensure_secure_dir(resolved_data / "recordings")

    explicit_cfg = ctx.obj.get("config_path") if ctx.obj else None
    cfg_path = explicit_cfg.resolve() if explicit_cfg is not None else (resolved_data / "config.toml")

    cfg = NVRConfig(
        storage=StorageConfig(data_dir=resolved_data),
        security=SecurityConfig(),
        web=WebConfig(tls_enabled=not no_tls),
    )

    key_path = cfg.resolved_master_key_file
    if key_path.exists():
        master_key = load_master_key(key_path)
    else:
        master_key = generate_master_key()
        save_master_key(key_path, master_key)

    if not no_tls:
        cert_path = cfg.resolved_tls_cert_file
        tls_key_path = cfg.resolved_tls_key_file
        if not cert_path.exists() or not tls_key_path.exists():
            generate_self_signed_cert(cert_path, tls_key_path)

    if admin_password_env:
        pw = os.environ.get(admin_password_env)
        if not pw:
            console.print(f"[red]Environment variable {admin_password_env} is empty or unset.[/red]")
            raise typer.Exit(code=1)
    else:
        pw = typer.prompt("Admin password", hide_input=True, confirmation_prompt=True)

    db = Database(cfg.resolved_db_path, derive_integrity_key(master_key))
    try:
        db.upsert_admin_user(admin_user, hash_password(pw))
    finally:
        db.close()

    save_config(cfg, cfg_path)
    console.print(f"[green]Initialized NVR in[/green] {resolved_data}")
    console.print(f"Config: {cfg_path}")
    console.print(f"Master key: {key_path} (0600)")
    console.print(f"Database: {cfg.resolved_db_path} (0600)")
    if not no_tls:
        console.print(f"TLS cert/key: {cfg.resolved_tls_cert_file}, {cfg.resolved_tls_key_file}")


@app.command()
def run(
    ctx: typer.Context,
    no_web: bool = typer.Option(False, "--no-web", help="Run without starting the web dashboard."),
    no_recorder: bool = typer.Option(False, "--no-recorder", help="Run web dashboard without starting RTSP recorders."),
) -> None:
    """Start the NVR recorder daemon and local web dashboard."""
    cfg_path, cfg, master_key, db, vault = _open_runtime(ctx)
    service = NVRService(
        config=cfg,
        db=db,
        master_key=master_key,
        vault=vault,
        config_path=cfg_path,
    )
    try:
        service.run(enable_web=not no_web, enable_recorder=not no_recorder)
    finally:
        db.close()


@camera_app.command("add")
def camera_add(
    ctx: typer.Context,
    id: str = typer.Option(..., "--id", help="Unique camera identifier (alphanumeric, _ or -)."),
    name: str = typer.Option(..., "--name", help="Human-friendly camera name."),
    url: str = typer.Option(..., "--url", help="Credential-free RTSP URL (rtsp://host:port/path)."),
    secret_ref: Optional[str] = typer.Option(None, "--secret-ref", help="Secret vault reference name."),
    transport: str = typer.Option("tcp", "--transport", help="RTSP transport: tcp or udp."),
    segment_seconds: int = typer.Option(300, "--segment-seconds", help="Target segment duration in seconds."),
    audio_mode: str = typer.Option("copy", "--audio-mode", help="Audio handling: copy, aac, or none."),
    max_age_days: Optional[float] = typer.Option(None, "--max-age-days", help="Camera retention age in days."),
    max_storage_gb: Optional[float] = typer.Option(None, "--max-storage-gb", help="Camera storage cap in GiB."),
    disabled: bool = typer.Option(False, "--disabled", help="Add camera in disabled state."),
) -> None:
    """Add a camera to config.toml."""
    cfg_path = _resolve_config_path(ctx)
    if not cfg_path.exists():
        console.print(f"[red]Config file not found:[/red] {cfg_path}")
        raise typer.Exit(code=1)
    cfg = load_config(cfg_path)
    cam = CameraConfig(
        id=id,
        name=name,
        rtsp_url=url,
        secret_ref=secret_ref,
        enabled=not disabled,
        rtsp_transport=transport,  # type: ignore[arg-type]
        segment_seconds=segment_seconds,
        audio_mode=audio_mode,  # type: ignore[arg-type]
        max_age_days=max_age_days,
        max_storage_gb=max_storage_gb,
    )
    if any(existing.id == cam.id for existing in cfg.cameras):
        console.print(f"[red]Camera ID already exists:[/red] {cam.id}")
        raise typer.Exit(code=1)
    cfg.cameras.append(cam)
    save_config(cfg, cfg_path)
    console.print(f"[green]Added camera[/green] {cam.id} ({cam.name})")


@camera_app.command("list")
def camera_list(ctx: typer.Context) -> None:
    """List configured cameras."""
    cfg_path = _resolve_config_path(ctx)
    cfg = load_config(cfg_path)
    table = Table(title="Configured Cameras")
    table.add_column("ID")
    table.add_column("Name")
    table.add_column("Enabled")
    table.add_column("RTSP URL")
    table.add_column("Secret Ref")
    table.add_column("Segment (s)")
    for cam in cfg.cameras:
        table.add_row(
            cam.id,
            cam.name,
            "yes" if cam.enabled else "no",
            cam.rtsp_url,
            cam.secret_ref or "—",
            str(cam.segment_seconds),
        )
    console.print(table)


@camera_app.command("remove")
def camera_remove(
    ctx: typer.Context,
    camera_id: str = typer.Argument(..., help="Camera ID to remove from config."),
) -> None:
    """Remove a camera from config.toml (keeps recorded footage)."""
    cfg_path = _resolve_config_path(ctx)
    cfg = load_config(cfg_path)
    before = len(cfg.cameras)
    cfg.cameras = [c for c in cfg.cameras if c.id != camera_id]
    if len(cfg.cameras) == before:
        console.print(f"[red]Camera not found:[/red] {camera_id}")
        raise typer.Exit(code=1)
    save_config(cfg, cfg_path)
    console.print(f"[green]Removed camera[/green] {camera_id}")


@camera_app.command("test")
def camera_test(
    ctx: typer.Context,
    camera_id: str = typer.Argument(..., help="Camera ID to probe over RTSP."),
) -> None:
    """Test RTSP connectivity and inspect stream codecs."""
    _, cfg, _, db, vault = _open_runtime(ctx)
    try:
        cam = next((c for c in cfg.cameras if c.id == camera_id), None)
        if cam is None:
            console.print(f"[red]Camera not found:[/red] {camera_id}")
            raise typer.Exit(code=1)
        try:
            info = probe_rtsp_camera(cam, vault)
        except Exception as exc:
            safe_err = get_scrub_filter().scrub(f"{type(exc).__name__}: {exc}")
            console.print(f"[red]Camera probe failed:[/red] {safe_err}")
            raise typer.Exit(code=1)
        console.print_json(data=info)
    finally:
        db.close()


@secret_app.command("set")
def secret_set(
    ctx: typer.Context,
    ref: str = typer.Argument(..., help="Secret reference name (e.g. front_door)."),
    username: Optional[str] = typer.Option(None, "--username", "-u", help="Camera RTSP username."),
    password_env: Optional[str] = typer.Option(
        None, "--password-env", help="Env var holding the camera RTSP password."
    ),
) -> None:
    """Store encrypted RTSP credentials in secrets.enc."""
    _, _, _, db, vault = _open_runtime(ctx)
    try:
        user = username if username is not None else typer.prompt("RTSP username")
        if password_env:
            pw = os.environ.get(password_env)
            if pw is None:
                console.print(f"[red]Environment variable {password_env} is unset.[/red]")
                raise typer.Exit(code=1)
        else:
            pw = typer.prompt("RTSP password", hide_input=True, confirmation_prompt=True)
        vault.set(ref, user, pw)
        console.print(f"[green]Stored secret[/green] '{ref}' in {vault.path}")
    finally:
        db.close()


@secret_app.command("list")
def secret_list(ctx: typer.Context) -> None:
    """List secret reference names in secrets.enc (never prints secrets)."""
    _, _, _, db, vault = _open_runtime(ctx)
    try:
        for ref in vault.list_refs():
            console.print(ref)
    finally:
        db.close()


@secret_app.command("delete")
def secret_delete(
    ctx: typer.Context,
    ref: str = typer.Argument(..., help="Secret reference name to delete."),
) -> None:
    """Remove a credential entry from secrets.enc."""
    _, _, _, db, vault = _open_runtime(ctx)
    try:
        if not vault.delete(ref):
            console.print(f"[red]Secret ref not found:[/red] {ref}")
            raise typer.Exit(code=1)
        console.print(f"[green]Deleted secret[/green] '{ref}'")
    finally:
        db.close()


@user_app.command("passwd")
def user_passwd(
    ctx: typer.Context,
    username: str = typer.Option("admin", "--username", "-u", help="Web UI admin username."),
    password_env: Optional[str] = typer.Option(
        None, "--password-env", help="Env var holding new password."
    ),
) -> None:
    """Create or update a local Web UI admin password."""
    _, _, _, db, _ = _open_runtime(ctx)
    try:
        if password_env:
            pw = os.environ.get(password_env)
            if not pw:
                console.print(f"[red]Environment variable {password_env} is empty or unset.[/red]")
                raise typer.Exit(code=1)
        else:
            pw = typer.prompt("New password", hide_input=True, confirmation_prompt=True)
        db.upsert_admin_user(username, hash_password(pw))
        console.print(f"[green]Updated password for[/green] {username}")
    finally:
        db.close()


@app.command("status")
def status_cmd(ctx: typer.Context) -> None:
    """Show storage, disk capacity, and camera recording status."""
    _, cfg, _, db, _ = _open_runtime(ctx)
    try:
        rec_dir = cfg.resolved_recordings_dir
        rec_dir.mkdir(parents=True, exist_ok=True)
        usage = shutil.disk_usage(rec_dir)
        stats = db.get_storage_stats()
        states = {s["camera_id"]: s for s in db.list_camera_states()}

        console.print(
            f"Recorded: [bold]{_fmt_bytes(stats['total_bytes'])}[/bold] "
            f"({stats['active_count']} segments, {stats['pinned_count']} pinned, "
            f"{stats['pruned_count']} pruned tombstones)"
        )
        console.print(
            f"Disk free: [bold]{_fmt_bytes(usage.free)}[/bold] / {_fmt_bytes(usage.total)}"
        )

        table = Table(title="Cameras")
        table.add_column("ID")
        table.add_column("Name")
        table.add_column("Status")
        table.add_column("Clips")
        table.add_column("Size")
        table.add_column("Last Frame")
        table.add_column("Last Error")
        for cam in cfg.cameras:
            st = states.get(cam.id, {})
            cs = stats["by_camera"].get(cam.id, {})
            table.add_row(
                cam.id,
                cam.name,
                str(st.get("status", "idle" if cam.enabled else "disabled")),
                str(cs.get("segment_count", 0)),
                _fmt_bytes(int(cs.get("total_bytes", 0))),
                str(st.get("last_frame_at") or "—"),
                str(st.get("last_error") or "—"),
            )
        console.print(table)
    finally:
        db.close()


@app.command("list")
def list_cmd(
    ctx: typer.Context,
    camera: Optional[str] = typer.Option(None, "--camera", help="Filter by camera ID."),
    pinned: bool = typer.Option(False, "--pinned", help="Show only pinned segments."),
    motion: bool = typer.Option(False, "--motion", help="Show only segments with detected motion."),
    include_pruned: bool = typer.Option(False, "--include-pruned", help="Include pruned tombstones."),
    limit: int = typer.Option(50, "--limit", min=1, max=1000, help="Max rows to show."),
) -> None:
    """List recorded segments."""
    _, _, _, db, _ = _open_runtime(ctx)
    try:
        rows = db.list_segments(
            camera_id=camera,
            pinned=True if pinned else None,
            has_motion=True if motion else None,
            statuses=None if include_pruned else ("active", "incomplete"),
            limit=limit,
            order="desc",
        )
        table = Table(title="Recorded Segments")
        table.add_column("Segment ID")
        table.add_column("Camera")
        table.add_column("Started (UTC)")
        table.add_column("Dur (s)")
        table.add_column("Size")
        table.add_column("Motion")
        table.add_column("Status")
        table.add_column("Pinned")
        for seg in rows:
            motion_str = f"yes ({seg.motion_events})" if seg.has_motion else "no"
            table.add_row(
                seg.segment_id,
                seg.camera_id,
                seg.started_at[:19],
                f"{seg.duration_sec:.1f}",
                _fmt_bytes(seg.ciphertext_size),
                motion_str,
                seg.status,
                f"yes ({seg.pin_note})" if seg.pinned and seg.pin_note else ("yes" if seg.pinned else "no"),
            )
        console.print(table)
    finally:
        db.close()


@app.command("pin")
def pin_cmd(
    ctx: typer.Context,
    segment_id: str = typer.Argument(..., help="Segment ID to pin."),
    note: Optional[str] = typer.Option(None, "--note", help="Optional note explaining why clip is pinned."),
) -> None:
    """Pin a segment so rolling retention never deletes it."""
    _, _, _, db, _ = _open_runtime(ctx)
    try:
        seg = db.set_pin(segment_id, True, note)
        if seg is None:
            console.print(f"[red]Segment not found or already pruned:[/red] {segment_id}")
            raise typer.Exit(code=1)
        console.print(f"[green]Pinned[/green] {segment_id}")
    finally:
        db.close()


@app.command("unpin")
def unpin_cmd(
    ctx: typer.Context,
    segment_id: str = typer.Argument(..., help="Segment ID to unpin."),
) -> None:
    """Unpin a segment so rolling retention can manage it normally."""
    _, _, _, db, _ = _open_runtime(ctx)
    try:
        seg = db.set_pin(segment_id, False, None)
        if seg is None:
            console.print(f"[red]Segment not found or already pruned:[/red] {segment_id}")
            raise typer.Exit(code=1)
        console.print(f"[green]Unpinned[/green] {segment_id}")
    finally:
        db.close()


@app.command("export")
def export_cmd(
    ctx: typer.Context,
    segment_id: str = typer.Argument(..., help="Segment ID to decrypt and export."),
    output: Path = typer.Option(..., "--output", "-o", help="Destination MP4 file path."),
    faststart: bool = typer.Option(False, "--faststart", help="Remux with moov atom at front for universal playback."),
    salvage: bool = typer.Option(False, "--salvage", help="Attempt recovery of intact chunks from incomplete crash segments."),
) -> None:
    """Decrypt and export a recorded segment to a standard MP4 file."""
    _, cfg, master_key, db, _ = _open_runtime(ctx)
    try:
        out = export_segment(
            cfg,
            db,
            master_key,
            segment_id,
            output,
            faststart=faststart,
            salvage=salvage,
        )
        console.print(f"[green]Exported[/green] {segment_id} -> {out}")
    except Exception as exc:
        console.print(f"[red]Export failed:[/red] {exc}")
        raise typer.Exit(code=1)
    finally:
        db.close()


@app.command("verify")
def verify_cmd(
    ctx: typer.Context,
    camera: Optional[str] = typer.Option(None, "--camera", help="Verify only a specific camera ID."),
    deep: bool = typer.Option(False, "--deep", help="Decrypt and verify AEAD tags and plaintext SHA-256 of every active segment."),
) -> None:
    """Verify HMAC-SHA256 segment chains, file digests, and optional AEAD decryption."""
    _, cfg, master_key, db, _ = _open_runtime(ctx)
    try:
        report = verify_integrity(cfg, db, master_key, camera_id=camera, deep=deep)
        if report.ok:
            console.print(
                f"[green]Integrity OK:[/green] checked {report.cameras_checked} camera chains, "
                f"{report.segments_checked} segments ({report.pruned_tombstones_checked} pruned tombstones)."
            )
            if report.active_part_files:
                console.print(
                    f"[yellow]Active .part files in progress:[/yellow] {', '.join(report.active_part_files)}"
                )
        else:
            console.print(f"[red]Integrity FAILED ({len(report.errors)} errors):[/red]")
            for err in report.errors:
                console.print(f"  - {err}")
            raise typer.Exit(code=1)
    finally:
        db.close()


@app.command("prune")
def prune_cmd(
    ctx: typer.Context,
    dry_run: bool = typer.Option(False, "--dry-run", help="Report what would be pruned without deleting."),
) -> None:
    """Run rolling retention policies now."""
    _, cfg, _, db, _ = _open_runtime(ctx)
    try:
        mgr = RetentionManager(cfg, db)
        report = mgr.run_once(dry_run=dry_run)
        prefix = "[DRY RUN] Would prune" if dry_run else "Pruned"
        console.print(
            f"{prefix} {len(report.pruned_segment_ids)} segment(s), freeing {_fmt_bytes(report.freed_bytes)}."
        )
        if report.disk_paused:
            console.print(
                "[red]WARNING: Disk free space remains below min_free_gb with only pinned segments left.[/red]"
            )
    finally:
        db.close()


@app.command("systemd-unit")
def systemd_unit_cmd(
    user: str = typer.Option("nvr", "--user", help="System user account to run the NVR service."),
    config_path: Path = typer.Option(Path("/etc/nvr/config.toml"), "--config-path", help="Config path passed to nvr run."),
) -> None:
    """Print a hardened systemd unit file for running NVR as a background daemon."""
    exec_bin = shutil.which("nvr") or str(Path(sys.executable).parent / "nvr")
    unit = f"""[Unit]
Description=Local Security-Focused RTSP NVR
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User={user}
Group={user}
ExecStart={exec_bin} --config {config_path} run
Restart=always
RestartSec=5
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=read-only
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
ReadWritePaths={config_path.parent}

[Install]
WantedBy=multi-user.target
"""
    typer.echo(unit)
