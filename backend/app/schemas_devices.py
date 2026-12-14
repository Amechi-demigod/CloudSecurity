"""Pydantic schemas for device management: the agent API (strictly validated,
size-limited input from endpoints) and the user-facing /api/devices API."""
from __future__ import annotations

import json
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from .agent_payload import AgentPayload
from .schemas import ORM, UTCDateTime

# Commands an agent can be asked to run, and the minimum role to queue each.
# The agent enforces its own copy of this allowlist as well.
COMMAND_ROLES: dict[str, str] = {
    "recheck_posture": "analyst",
    "collect_logs": "analyst",
    "lock_device": "admin",
    "restart_agent": "admin",
    "update_check_in_interval": "admin",
    "enable_lost_mode": "admin",
    "disable_lost_mode": "admin",
    # Check in now and start an offered (signed) update without the random delay.
    "check_for_update": "analyst",
    "isolate_host": "analyst",
    "restore_host": "admin",
    # Never queued through POST /commands: POST /api/devices/{id}/remote-sessions
    # (View only: analyst; View and control: admin, app/services/remote_sessions.py).
    "start_remote_session": "analyst",
    # Never queued through POST /commands: wipe needs a two-person approval,
    # scripts go through /api/scripts/run (approval unless the signed risk is low).
    "wipe_device": "admin",
    "run_script": "admin",
    # Never queued through POST /commands: POST /api/devices/{id}/os-updates/scan
    # ("Check for updates now", read-only Windows Update search, app/services/os_updates.py).
    "scan_os_updates": "analyst",
    # Never queued through POST /commands: directory sources (admin) queue it
    # for their designated collectors (app/directory/service.py).
    "directory_sync": "admin",
    # Built-in endpoint actions (agent 1.4.0+, Windows only for now,
    # app/services/endpoint_actions.py). No second-admin approval; every
    # request and result is audited.
    "manage_service": "admin",
    "uninstall_software": "admin",
    "block_usb_storage": "admin",
    "unblock_usb_storage": "admin",
}
CommandType = Literal["recheck_posture", "collect_logs", "lock_device", "restart_agent", "update_check_in_interval",
                      "enable_lost_mode", "disable_lost_mode", "check_for_update", "isolate_host", "restore_host",
                      "manage_service", "uninstall_software", "block_usb_storage", "unblock_usb_storage"]
CommandStatus = Literal["pending", "delivered", "succeeded", "failed", "rejected", "expired", "cancelled"]
OsFamily = Literal["windows", "macos", "linux"]
MIN_INTERVAL_SECONDS = 300
MAX_INTERVAL_SECONDS = 86400

Str64 = Annotated[str, StringConstraints(max_length=64)]
Str128 = Annotated[str, StringConstraints(max_length=128)]
Str255 = Annotated[str, StringConstraints(max_length=255)]
Str1k = Annotated[str, StringConstraints(max_length=1024)]
CheckName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,39}$")]

MAX_DATA_JSON = 16 * 1024  # bytes of free-form data per posture check


class Strict(AgentPayload):
    """Agent input (enroll, check-in, command results). Unknown fields are ignored, not rejected, so a
    newer agent never breaks against an older server (app/agent_payload.py)."""


# ----------------------------------------------------------------------------- agent API
class EnrollDevice(Strict):
    hostname: Str255 = Field(min_length=1)
    os_family: OsFamily
    os_name: Str128 = ""
    os_version: Str64 = ""
    serial_number: Str128 = ""
    machine_id: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")] | Literal[""] = ""
    agent_version: Annotated[str, StringConstraints(max_length=32)] = ""


class EnrollRequest(Strict):
    token: Annotated[str, StringConstraints(min_length=10, max_length=128)]
    device: EnrollDevice


class EnrollResponse(BaseModel):
    device_id: str
    device_secret: str
    check_in_interval_seconds: int
    command_poll_seconds: int
    server_time: UTCDateTime
    reenrolled: bool


class Disk(Strict):
    mount: Str255 = ""
    filesystem: Str64 = ""
    size_bytes: int | None = Field(None, ge=0)
    free_bytes: int | None = Field(None, ge=0)


class NetInterface(Strict):
    name: Str128 = ""
    mac: Str64 = ""
    ips: list[Str64] = Field(default_factory=list, max_length=32)


_GUID = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
_SID = r"^S-1-[0-9-]{1,180}$"
_DNS = r"^[a-z0-9._-]{1,255}$"
Guid = Annotated[str, StringConstraints(pattern=_GUID, to_lower=True)] | Literal[""]
Sid = Annotated[str, StringConstraints(pattern=_SID)] | Literal[""]
DnsName = Annotated[str, StringConstraints(pattern=_DNS, to_lower=True)] | Literal[""]


class DirectoryJoin(Strict):
    """Directory membership of the device (docs/DIRECTORY_DISCOVERY.md#domain-join-facts):
    the AD domain it is joined to, its computer account SID, its Entra ID device
    and Intune enrollment. Every field is optional ("" = unknown)."""
    ad_domain: DnsName = ""
    ad_netbios: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._ -]{0,64}$")] = ""
    ad_forest: DnsName = ""
    ad_domain_sid: Sid = ""
    ad_computer_sid: Sid = ""
    ad_object_guid: Guid = ""
    dns_hostname: DnsName = ""
    entra_device_id: Guid = ""
    entra_tenant_id: Guid = ""
    entra_join_type: Literal["joined", "registered", ""] = ""
    intune_enrollment_id: Guid = ""
    source: Annotated[str, StringConstraints(pattern=r"^[a-z_]{0,16}$")] = ""


class DeviceClassification(Strict):
    """Role, form factor and virtualisation the agent reads locally (agents
    1.4.0+, docs/DEVICE_MANAGEMENT.md#device-class). "" / None = unknown."""
    role: Literal["workstation", "server", "domain_controller", ""] = ""
    role_source: Annotated[str, StringConstraints(pattern=r"^[a-z_]{0,64}$")] = ""
    form_factor: Literal["laptop", "desktop", "server", "tablet", "other", ""] = ""
    chassis_type: int | None = Field(None, ge=0, le=255)
    is_virtual: bool | None = None
    hypervisor: Annotated[str, StringConstraints(pattern=r"^[a-z0-9_-]{0,32}$")] = ""
    cloud_provider: Annotated[str, StringConstraints(pattern=r"^[a-z0-9_-]{0,32}$")] = ""
    cloud_instance_id: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._:-]{0,128}$")] = ""


class DeviceInfo(Strict):
    hostname: Str255 = Field(min_length=1)
    os_family: OsFamily
    os_name: Str128 = ""
    os_version: Str64 = ""
    os_build: Str64 = ""
    architecture: Annotated[str, StringConstraints(max_length=32)] = ""
    serial_number: Str128 = ""
    manufacturer: Str128 = ""
    model: Str128 = ""
    cpu: Str255 = ""
    cpu_cores: int | None = Field(None, ge=0, le=4096)
    memory_bytes: int | None = Field(None, ge=0)
    disks: list[Disk] = Field(default_factory=list, max_length=64)
    uptime_seconds: int | None = Field(None, ge=0)
    last_boot: datetime | None = None
    logged_in_users: list[Str128] = Field(default_factory=list, max_length=64)
    network: list[NetInterface] = Field(default_factory=list, max_length=64)
    timezone: Str64 = ""
    agent_version: Annotated[str, StringConstraints(max_length=32)] = ""
    # Agents >= 1.3.0; omitted when the device is not joined to any directory.
    directory_join: DirectoryJoin | None = None
    # Agents >= 1.4.0; older agents: inferred from os_name / model (app/device_class.py).
    classification: DeviceClassification | None = None


class PostureCheck(Strict):
    # pass / fail / unknown; "info" for data-only checks such as local admins.
    status: Literal["pass", "fail", "unknown", "info"]
    detail: Str1k = ""
    error: Str1k | None = None
    data: dict[str, Any] = Field(default_factory=dict)

    @field_validator("data")
    @classmethod
    def _data_small(cls, v: dict[str, Any]) -> dict[str, Any]:
        if len(json.dumps(v, default=str)) > MAX_DATA_JSON:
            raise ValueError(f"posture check data larger than {MAX_DATA_JSON} bytes")
        return v


class SoftwareItem(Strict):
    name: Str255 = Field(min_length=1)
    version: Str128 = ""
    publisher: Str255 = ""
    identifier: Str255 = ""
    install_date: Annotated[str, StringConstraints(max_length=32)] = ""
    source: Annotated[str, StringConstraints(max_length=32)] = ""
    # Linux packages (agents 1.7.0+): OSV ecosystem ("" = not covered by OSV), source package and source version.
    ecosystem: Annotated[str, StringConstraints(max_length=64)] = ""
    source_name: Str255 = ""
    source_version: Str128 = ""


class ServiceItem(Strict):
    """One Windows service (agents 1.4.0+)."""
    name: Annotated[str, StringConstraints(min_length=1, max_length=256)]
    display_name: Annotated[str, StringConstraints(max_length=256)] = ""
    status: Literal["running", "stopped", "start_pending", "stop_pending", "paused", "other"]
    start_type: Literal["boot", "system", "auto", "auto_delayed", "manual", "disabled", "other"]


class CheckinRequest(Strict):
    schema_version: Literal[1] = 1
    collected_at: datetime | None = None
    device: DeviceInfo
    posture: dict[CheckName, PostureCheck] = Field(default_factory=dict, max_length=40)
    # None = not collected this time (keep the previous list).
    software: list[SoftwareItem] | None = Field(None, max_length=10000)
    # Windows services (agents 1.4.0+) or Linux systemd services (1.7.0+); None = not collected (keep the previous list).
    services: list[ServiceItem] | None = Field(None, max_length=2000)
    errors: dict[CheckName, Str1k] = Field(default_factory=dict, max_length=40)


class CheckinResponse(BaseModel):
    device_id: str
    server_time: UTCDateTime
    pending_commands: int
    issues: list[str]
    # Signed agent release this device should install (docs/AGENT_UPDATES.md).
    update: dict[str, Any] | None = None


class AgentCommand(BaseModel):
    id: str
    device_id: str
    type: str
    params: dict[str, Any]
    nonce: str
    issued_at: UTCDateTime
    expires_at: UTCDateTime


class AgentCommandList(BaseModel):
    server_time: UTCDateTime
    commands: list[AgentCommand]


class CommandResultIn(Strict):
    nonce: Annotated[str, StringConstraints(min_length=16, max_length=64)]
    status: Literal["succeeded", "failed", "rejected"]
    output: Annotated[str, StringConstraints(max_length=16384)] = ""
    # run_script only: the script's exit code.
    exit_code: int | None = Field(None, ge=-(2**31), le=2**32)
    # isolate_host / restore_host only (see validate_result_data): pre-flight
    # findings and crash-recovery outcomes, strictly validated per command type
    # so this can't become an unvalidated dumping ground for other commands.
    result_data: dict[str, Any] = Field(default_factory=dict)


class IsolateHostResultData(Strict):
    """Suspend sign-in: pre-flight findings reported with the command result."""
    local_admins: list[Str255] = Field(default_factory=list, max_length=64)
    laps_configured: bool | None = None
    laps_backs_up_to_entra: bool | None = None
    error_code: Literal["ERR_NO_LOCAL_ADMIN_PRESENT"] | None = None
    # SIDs of built-in service/virtual accounts the Windows backend deliberately
    # left holding the logon rights (never removed, never counted as an admin).
    kept_service_accounts: list[Str255] | None = Field(None, max_length=64)


class RestoreHostResultData(Strict):
    """Restore sign-in reports no structured findings today; this only exists
    so an empty result_data validates and any unexpected key is rejected."""


class RemoteSessionResultData(Strict):
    """start_remote_session: why the session could not start (failed results)."""
    error_code: Annotated[str, StringConstraints(pattern=r"^ERR_[A-Z_]{1,40}$")] | None = None


StartType = Literal["boot", "system", "auto", "auto_delayed", "manual", "disabled", "other", ""]
ActionErrorCode = Annotated[str, StringConstraints(pattern=r"^ERR_[A-Z_]{1,40}$")]


class ManageServiceResultData(Strict):
    """manage_service: the service's state after the action and, for disable /
    restore, the startup type it had before (restore puts that back)."""
    service: Str255 = ""
    action: Literal["stop", "start", "disable", "restore", ""] = ""
    status: Literal["running", "stopped", "start_pending", "stop_pending", "paused", "other", ""] = ""
    start_type: StartType = ""
    previous_start_type: StartType = ""
    restored_start_type: StartType = ""
    error_code: ActionErrorCode | None = None


class UninstallResultData(Strict):
    name: Str255 = ""
    version: Str128 = ""
    method: Literal["msi", "quiet_uninstall_string", ""] = ""
    reboot_required: bool | None = None
    verified: bool | None = None
    already_removed: bool | None = None
    error_code: ActionErrorCode | None = None


class UsbStorageResultData(Strict):
    """block / unblock_usb_storage: the USB storage state after the action."""
    blocked: bool | None = None
    usbstor_start: int | None = Field(None, ge=0, le=2**32)
    removable_disks_deny_read: bool | None = None
    removable_disks_deny_write: bool | None = None
    deny_all_removable: bool | None = None
    error_code: ActionErrorCode | None = None


RESULT_DATA_SCHEMAS: dict[str, type[Strict]] = {
    "isolate_host": IsolateHostResultData,
    "restore_host": RestoreHostResultData,
    "start_remote_session": RemoteSessionResultData,
    "manage_service": ManageServiceResultData,
    "uninstall_software": UninstallResultData,
    "block_usb_storage": UsbStorageResultData,
    "unblock_usb_storage": UsbStorageResultData,
}


def validate_result_data(cmd_type: str, data: dict[str, Any]) -> dict[str, Any]:
    """Strictly validate a command result's result_data: only isolate_host,
    restore_host, start_remote_session and the endpoint actions may send any,
    each against its own schema (unknown keys rejected); every other command
    type must send an empty dict."""
    schema = RESULT_DATA_SCHEMAS.get(cmd_type)
    if schema is None:
        if data:
            raise ValueError(f"{cmd_type} does not accept result_data")
        return {}
    validated = schema.model_validate(data).model_dump(exclude_none=True)
    if len(json.dumps(validated, default=str)) > MAX_DATA_JSON:
        raise ValueError(f"result_data larger than {MAX_DATA_JSON} bytes")
    return validated


class CommandAckIn(Strict):
    """wipe_device: the agent's final acknowledgement before it starts the wipe."""
    nonce: Annotated[str, StringConstraints(min_length=16, max_length=64)]


# ----------------------------------------------------------------------------- user API
class DeviceIssue(BaseModel):
    code: str
    severity: Literal["critical", "high", "medium", "low"]
    title: str
    detail: str = ""


class DeviceSummaryOut(ORM):
    id: str
    hostname: str
    os_family: str
    os_name: str
    os_version: str
    architecture: str
    serial_number: str
    manufacturer: str
    model: str
    agent_version: str
    status: str
    enrolled_at: UTCDateTime
    last_seen_at: UTCDateTime | None
    last_checkin_at: UTCDateTime | None
    logged_in_users: list[str] = []
    device_group: str | None = None
    health: Literal["healthy", "warning", "critical", "unknown"]
    connectivity: Literal["active", "stale", "inactive", "never"]
    issues: list[DeviceIssue]
    # active | lost | wipe_pending | revoked (for asset / lifecycle views)
    device_state: str = "active"
    # Marked missing (docs/DEVICE_TRACKING.md#missing-device-mode); it stays a flag next to the state.
    missing: bool = False
    # workstation | server | domain_controller | None; class_source agent | inferred.
    device_class: str | None = None
    class_source: str | None = None
    form_factor: str | None = None
    is_virtual: bool | None = None
    hypervisor: str | None = None
    cloud_provider: str | None = None
    cloud_instance_id: str | None = None
    # USB mass storage as last reported (agents 1.4.0+, Windows): blocked | allowed | None (unknown).
    usb_storage: Literal["blocked", "allowed"] | None = None
    # Missing OS updates summary (Windows, agent 1.4.0+); None = no report.
    os_updates: dict[str, Any] | None = None


class DeviceDetailOut(DeviceSummaryOut):
    os_build: str
    last_ip: str | None
    check_in_interval_seconds: int
    software_count: int
    updates_pending_since: UTCDateTime | None
    revoked_at: UTCDateTime | None
    inventory: dict[str, Any]
    posture: dict[str, Any]
    collection_errors: dict[str, Any]
    lost_mode: dict[str, Any] = {}
    wipe: dict[str, Any] = {}
    isolation: dict[str, Any] = {}
    # Directory membership reported by the agent (docs/DIRECTORY_DISCOVERY.md).
    directory_join: dict[str, Any] = {}
    # The scanned cloud resource this VM is ({"id", "name", "type", "provider", "region"}).
    cloud_resource: dict[str, Any] | None = None
    # Built-in endpoint actions: supported / why not, USB state, protected services.
    endpoint_actions: dict[str, Any] = {}


class SoftwareOut(ORM):
    name: str
    version: str
    publisher: str
    identifier: str
    install_date: str
    source: str
    ecosystem: str = ""
    source_name: str = ""
    source_version: str = ""


class ServiceOut(ORM):
    name: str
    display_name: str
    status: str
    start_type: str


class SnapshotOut(ORM):
    id: int
    received_at: UTCDateTime
    collected_at: UTCDateTime | None
    agent_version: str
    os_version: str
    posture: dict[str, Any]
    issues: list[str]
    software_count: int | None


class CommandOut(ORM):
    id: str
    device_id: str
    type: str
    params: dict[str, Any]
    status: str
    reason: str
    requested_by_email: str | None
    created_at: UTCDateTime
    expires_at: UTCDateTime
    delivered_at: UTCDateTime | None
    completed_at: UTCDateTime | None
    output: str
    log_bundle_id: str | None
    exit_code: int | None = None
    result_data: dict[str, Any] | None = None
    approval_id: str | None = None
    approved_by_email: str | None = None
    acknowledged_at: UTCDateTime | None = None


class CommandCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: CommandType
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=500)]
    params: dict[str, Any] = Field(default_factory=dict)
    expires_in_hours: float | None = Field(None, gt=0, le=168)
    # enable_lost_mode: the device name typed again by the admin.
    confirm_hostname: Annotated[str, StringConstraints(max_length=255)] | None = None


class DeviceAction(BaseModel):
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=500)]


class EnrollmentTokenCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]
    # 1 = single use; None = unlimited until expiry.
    max_uses: int | None = Field(1, ge=1, le=100000)
    expires_in_hours: float = Field(24, gt=0, le=24 * 90)


class InstallerCreate(BaseModel):
    """A downloadable installer with a dedicated multi-use enrollment token."""
    model_config = ConfigDict(extra="forbid")

    platform: Literal["windows-msi", "macos-pkg", "linux-enroll"]
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)] | None = None
    expires_in_days: int = Field(30, ge=1, le=365)
    max_devices: int = Field(500, ge=1, le=100000)
    device_group: Annotated[str, StringConstraints(strip_whitespace=True, max_length=64,
                                                   pattern=r"^[A-Za-z0-9][A-Za-z0-9 ._\-]*$")] | None = None
    # None: include the private CA when the server has one configured.
    include_ca: bool | None = None
    # Windows only: devices installed from this package opt in to remote wipe
    # (stored in the agent's protected local state; default off).
    allow_wipe: bool = False


class EnrollmentTokenOut(ORM):
    id: str
    name: str
    token_prefix: str
    package_platform: str | None = None
    device_group: str | None = None
    max_uses: int | None
    use_count: int
    created_by: str | None
    created_at: UTCDateTime
    expires_at: UTCDateTime
    last_used_at: UTCDateTime | None
    revoked_at: UTCDateTime | None
    state: Literal["active", "expired", "exhausted", "revoked"]


class EnrollmentTokenCreated(EnrollmentTokenOut):
    token: str  # shown exactly once
