import base64
import ipaddress
import re
import unicodedata
from datetime import UTC, datetime, timedelta
from typing import Annotated, Generic, Literal, TypeVar
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric import x25519
from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    EmailStr,
    Field,
    field_validator,
    model_validator,
)

Name = Annotated[str, Field(min_length=1, max_length=80)]
Token = Annotated[str, Field(min_length=32, max_length=512)]
Role = Literal["owner", "admin", "operator", "auditor", "member"]
Protocol = Literal["tcp", "udp", "icmp"]
Status = Literal["active", "disabled"]
TRAFFIC_MAX_AGE_SECONDS = 30
TRAFFIC_CLOCK_SKEW_SECONDS = 5
MAX_TRAFFIC_PEERS = 16
MAX_ACTIVITY_DEVICES = 200
MAX_ACTIVITY_PLANS = 400
MAX_ACTIVITY_VPNS = 512
UTC_RFC3339 = r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|\+00:00)$"
DIAGNOSTIC_CODES = {
    "apply_failed",
    "permission_denied",
    "kernel_unavailable",
    "wireguard_unavailable",
    "firewall_unavailable",
    "invalid_state",
    "lease_expired",
    "clock_skew",
    "interface_conflict",
    "unsupported_platform",
    "rollback_failed",
    "configuration_failed",
    "simulation",
    "authorization_expired",
    "protected_storage_unavailable",
    "invalid_configuration",
    "protected_state_io_failed",
    "invalid_restart_state",
    "ownership_collision",
    "forwarding_disabled",
    "network_tool_failed",
    "reconciliation_deadline_exceeded",
    "control_plane_unavailable",
    "control_plane_rejected",
    "invalid_control_plane_response",
    "invalid_certificate",
    "invalid_token",
    "invalid_id",
    "invalid_key",
    "invalid_interface",
    "invalid_endpoint",
    "invalid_network",
    "noncanonical_network",
    "unauthorized_source",
    "invalid_server_address",
    "invalid_ports",
    "limit_exceeded",
    "duplicate_rule",
    "lease_too_long",
    "ownership_mismatch",
    "unsupported_schema_or_revision",
    "invalid_port",
    "duplicate_gateway",
    "duplicate_peer",
    "cross_peer_source_overlap",
    "duplicate_peer_key",
    "inconsistent_device_identity",
    "protected_network_overlap",
    "invalid_snapshot_lease",
    "invalid_peer_lease",
    "unsupported_ipv6",
    "unsupported_full_tunnel",
    "unsupported_nonprivate_destination",
    "unsupported_dns",
    "invalid_json",
    "invalid_revision",
    "stale_revision",
    "revision_payload_changed",
}


def utc_datetime(value):
    if isinstance(value, str) and len(value) <= 35 and re.fullmatch(UTC_RFC3339, value):
        value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if (
        not isinstance(value, datetime)
        or value.utcoffset() != timedelta(0)
        or value.year < 1970
    ):
        raise ValueError("A UTC RFC3339 timestamp at or after the Unix epoch is required")
    return value


TrafficTimestamp = Annotated[
    datetime,
    BeforeValidator(utc_datetime),
    Field(json_schema_extra={"pattern": UTC_RFC3339, "minLength": 20, "maxLength": 35}),
]
UnsignedCounter = Annotated[
    str, Field(strict=True, pattern=r"^(0|[1-9][0-9]{0,19})$", max_length=20)
]


def public_key(value: str) -> str:
    try:
        decoded = base64.b64decode(value, validate=True)
        if len(decoded) != 32 or base64.b64encode(decoded).decode() != value:
            raise ValueError("invalid key")
        x25519.X25519PrivateKey.generate().exchange(
            x25519.X25519PublicKey.from_public_bytes(decoded)
        )
    except (ValueError, TypeError) as error:
        raise ValueError(
            "A canonical non-degenerate 32-byte WireGuard public key is required"
        ) from error
    return value


def network(value: str, *, host: bool = False) -> str:
    try:
        parsed = ipaddress.ip_network(value, strict=False)
    except ValueError as error:
        raise ValueError(
            "Only literal IPv4 addresses or CIDRs are supported; DNS is unsupported"
        ) from error
    if parsed.version != 4:
        raise ValueError("IPv6 is unsupported in the MVP")
    if parsed.prefixlen == 0:
        raise ValueError("Full-tunnel routes are unsupported in the MVP")
    if host and parsed.prefixlen != 32:
        raise ValueError("Gateway addresses must be IPv4 /32")
    return str(parsed)


def endpoint(value: str) -> str:
    if value.count(":") != 1 or "/" in value or "@" in value:
        raise ValueError("Endpoint must be an IPv4 or hostname followed by a UDP port")
    hostname, port = value.rsplit(":", 1)
    if not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError("Endpoint port must be between 1 and 65535")
    hostname = hostname.lower().rstrip(".")
    try:
        hostname = str(ipaddress.IPv4Address(hostname))
    except ValueError:
        if (
            len(hostname) > 253
            or not all(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                for part in hostname.split(".")
            )
            or re.fullmatch(r"[0-9.]+", hostname)
        ):
            raise ValueError("Endpoint hostname is invalid")
    return f"{hostname}:{int(port)}"


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="after")
    def nonempty_patch(self):
        if self.__class__.__name__.endswith("Patch"):
            if not self.model_fields_set or any(
                getattr(self, key) is None for key in self.model_fields_set
            ):
                raise ValueError("PATCH must contain non-null supported state changes")
        return self

    @field_validator("*", mode="after")
    @classmethod
    def safe_text(cls, value, info):
        if isinstance(value, str) and info.field_name not in {
            "password",
            "csr_pem",
            "certificate_pem",
            "ca_certificate_pem",
        }:
            if any(unicodedata.category(character).startswith("C") for character in value):
                raise ValueError("Control characters are not accepted")
            if info.field_name in {
                "name",
                "display_name",
                "city",
                "version",
                "os_version",
                "client_version",
            } and (not value.strip() or value != value.strip()):
                raise ValueError("Names and version metadata must be nonempty and trimmed")
        return value


class Register(Strict):
    email: EmailStr
    password: Annotated[
        str,
        Field(
            min_length=12,
            max_length=128,
            repr=False,
            json_schema_extra={"format": "password", "writeOnly": True},
        ),
    ]
    display_name: Name

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value):
        return str(value).casefold()


class Empty(Strict):
    pass


class Login(Strict):
    email: EmailStr
    password: Annotated[
        str,
        Field(
            min_length=1,
            max_length=128,
            repr=False,
            json_schema_extra={"format": "password", "writeOnly": True},
        ),
    ]
    totp_code: Annotated[str | None, Field(pattern=r"^[0-9]{6}$")] = None

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value):
        return str(value).casefold()


class TokenInput(Strict):
    token: Token


class RefreshInput(Strict):
    refresh_token: Token


class TOTPInput(Strict):
    totp_code: Annotated[str, Field(pattern=r"^[0-9]{6}$")]


class DeviceCreate(Strict):
    name: Name
    platform: Literal["windows", "linux", "macos"]
    public_key: str
    os_version: Name | None = None
    client_version: Name | None = None
    _public_key = field_validator("public_key")(public_key)


class DevicePatch(Strict):
    name: Name | None = None
    status: Literal["approved", "revoked"] | None = None


class KeyRotate(Strict):
    public_key: str
    _public_key = field_validator("public_key")(public_key)


class MembershipPatch(Strict):
    role: Role | None = None
    status: Literal["approved", "denied", "suspended"] | None = None


class GroupCreate(Strict):
    name: Name


class GroupPatch(Strict):
    name: Name | None = None
    status: Status | None = None
    user_ids: Annotated[list[UUID] | None, Field(max_length=1000)] = None


class WorkerTokenCreate(Strict):
    name: Name
    ttl_seconds: Annotated[int, Field(ge=60, le=3600)] = 600


class WorkerPatch(Strict):
    name: Name | None = None
    status: Literal["revoked"] | None = None


class WorkerEnroll(Strict):
    registration_token: Token
    name: Name
    csr_pem: Annotated[str, Field(min_length=80, max_length=16384)]


class WorkerRotate(Strict):
    csr_pem: Annotated[str, Field(min_length=80, max_length=16384)]


class VPNCreate(Strict):
    name: Name
    worker_id: UUID
    country_code: Annotated[str, Field(pattern=r"^[A-Za-z]{2}$")]
    city: Name
    endpoint: Annotated[str, Field(max_length=259)]
    interface_name: Annotated[str, Field(pattern=r"^llwg[A-Za-z0-9_]{1,11}$", max_length=15)]
    listen_port: Annotated[int, Field(ge=1, le=65535)]
    server_address: str
    server_public_key: str | None = None
    _endpoint = field_validator("endpoint")(endpoint)

    @field_validator("server_address")
    @classmethod
    def address(cls, value):
        return network(value, host=True)

    @field_validator("country_code")
    @classmethod
    def uppercase(cls, value):
        return value.upper()

    @field_validator("server_public_key")
    @classmethod
    def key(cls, value):
        return public_key(value) if value is not None else None


class VPNPatch(Strict):
    name: Name | None = None
    country_code: Annotated[str | None, Field(pattern=r"^[A-Z]{2}$")] = None
    city: Name | None = None
    endpoint: str | None = None
    status: Status | None = None

    @field_validator("endpoint")
    @classmethod
    def normalize_endpoint(cls, value):
        return endpoint(value) if value is not None else None


class Scope(Strict):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "allOf": [
                {
                    "if": {"properties": {"protocol": {"enum": ["tcp", "udp"]}}},
                    "then": {
                        "required": ["port_from", "port_to"],
                        "properties": {
                            "port_from": {"type": "integer"},
                            "port_to": {"type": "integer"},
                        },
                    },
                    "else": {
                        "properties": {"port_from": {"type": "null"}, "port_to": {"type": "null"}}
                    },
                }
            ]
        },
    )
    protocol: Protocol
    port_from: Annotated[int | None, Field(ge=1, le=65535)] = None
    port_to: Annotated[int | None, Field(ge=1, le=65535)] = None

    @model_validator(mode="after")
    def ports(self):
        if self.protocol == "icmp":
            if self.port_from is not None or self.port_to is not None:
                raise ValueError("ICMP does not accept ports")
        elif self.port_from is None or self.port_to is None or self.port_from > self.port_to:
            raise ValueError("TCP/UDP require a nonempty explicit port range")
        return self


class ResourceCreate(Scope):
    name: Name
    vpn_id: UUID
    destination: Annotated[
        str,
        Field(
            max_length=18,
            description="RFC1918 private IPv4 IP or CIDR; IPv6, DNS, public destinations and full-tunnel are unsupported.",
        ),
    ]

    @field_validator("destination")
    @classmethod
    def private_destination(cls, value):
        normalized = network(value)
        parsed = ipaddress.ip_network(normalized)
        if not any(
            parsed.subnet_of(ipaddress.ip_network(private))
            for private in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        ):
            raise ValueError("Public IPv4 resource destinations are unsupported in the MVP")
        return normalized


class ResourcePatch(Strict):
    name: Name | None = None
    status: Status | None = None


class ConfigurationCreate(Strict):
    name: Name
    vpn_id: UUID
    resource_ids: Annotated[list[UUID], Field(min_length=1, max_length=128)]


class ConfigurationPatch(Strict):
    name: Name | None = None
    status: Status | None = None
    resource_ids: Annotated[list[UUID] | None, Field(min_length=1, max_length=128)] = None


class SubjectInput(Strict):
    subject_type: Literal["user", "group", "device"]
    subject_id: UUID


class GrantCreate(SubjectInput):
    configuration_id: UUID
    valid_from: datetime | None = None
    valid_until: datetime | None = None

    @field_validator("valid_from", "valid_until")
    @classmethod
    def timezone(cls, value):
        if value is not None and (value.tzinfo is None or value.utcoffset() is None):
            raise ValueError("An explicit UTC offset is required")
        return value

    @model_validator(mode="after")
    def interval(self):
        if self.valid_from and self.valid_until and self.valid_until <= self.valid_from:
            raise ValueError("valid_until must be after valid_from")
        return self


class GrantPatch(Strict):
    status: Literal["revoked"]


class PolicyCreate(SubjectInput, Scope):
    resource_id: UUID
    action: Literal["allow", "deny"]


class PolicyPatch(Strict):
    status: Status | None = None
    action: Literal["allow", "deny"] | None = None


class Selection(Strict):
    device_id: UUID
    selected_configurations: Annotated[list[UUID], Field(max_length=64)]
    local_subnets: Annotated[list[str], Field(max_length=64)]

    @field_validator("selected_configurations")
    @classmethod
    def configurations(cls, value):
        return sorted(set(value), key=str)

    @field_validator("local_subnets")
    @classmethod
    def subnets(cls, value):
        return sorted(set(network(item) for item in value))


class PlanCreate(Selection):
    selection_revision: Annotated[int | None, Field(ge=0)] = None


class ACL(Scope):
    destination: str
    action: Literal["allow", "deny"]


class Gateway(Strict):
    vpn_id: UUID
    worker_id: UUID
    endpoint: str
    server_public_key: str
    routes: list[str]
    dns: list[str] = Field(max_length=0)
    resources: list[ACL]


class Candidate(Strict):
    device_id: UUID
    device_public_key: str
    client_tunnel_address: str
    selected_configurations: list[UUID]
    gateways: list[Gateway]
    policy_revision: int


class ClientPlan(Candidate):
    schema_version: Literal[1] = 1
    plan_id: UUID
    organization_id: UUID
    revision: int
    expires_at: datetime


class SignedPlan(Strict):
    plan: ClientPlan
    signature: str
    key_id: str


class Conflict(Strict):
    code: str
    vpn_ids: list[UUID] = Field(default_factory=list)
    destinations: list[str] = Field(default_factory=list)


class ValidationResult(Strict):
    valid: bool
    candidate: Candidate | None = None
    conflicts: list[Conflict] = Field(default_factory=list)


class PlanResult(Strict):
    id: UUID
    revision: int
    status: str
    error: dict | None = None
    signed_plan: SignedPlan | None = None
    previous_plan_id: UUID | None = None
    enforcement_deadline: datetime | None = None


class UserPublic(Strict):
    id: UUID
    email: str
    display_name: str
    email_verified: bool
    mfa_enabled: bool


class MembershipPublic(Strict):
    id: UUID
    organization_id: UUID
    role: Role
    status: str


class Me(Strict):
    user: UserPublic
    memberships: list[MembershipPublic]
    organization_id: UUID
    role: Role


class SessionResult(Strict):
    access_token: str
    refresh_token: str
    expires_in: int
    user: UserPublic
    mfa_setup_required: bool = False


class DevicePublic(Strict):
    id: UUID
    organization_id: UUID
    user_id: UUID
    name: str
    platform: str
    public_key: str
    os_version: str | None
    client_version: str | None
    status: str
    tunnel_address: str | None
    selection_revision: int
    last_seen_at: datetime | None
    diagnostic_state: str | None
    created_at: datetime


class WorkerPublic(Strict):
    id: UUID
    organization_id: UUID
    name: str
    status: str
    desired_revision: int
    applied_revision: int
    last_seen_at: datetime | None
    version: str | None
    capabilities: list[str]
    error_code: str | None
    created_at: datetime
    reconciliation_status: str | None = None
    enforcement_deadline: datetime | None = None


class Peer(Strict):
    device_id: UUID
    public_key: str
    allowed_ips: list[str]
    expires_at: datetime
    resources: list[ACL]


class DesiredGateway(Strict):
    vpn_id: UUID
    interface_name: str
    listen_port: int
    server_address: str
    peers: list[Peer]


class DesiredSnapshot(Strict):
    schema_version: Literal[1] = 1
    organization_id: UUID
    worker_id: UUID
    revision: int
    issued_at: datetime
    expires_at: datetime
    gateways: list[DesiredGateway]


class GatewayStatus(Strict):
    vpn_id: UUID
    public_key: str
    error_code: str | None = None
    _public_key = field_validator("public_key")(public_key)

    @field_validator("error_code")
    @classmethod
    def safe_code(cls, value):
        if value is not None and value not in DIAGNOSTIC_CODES:
            raise ValueError("Unknown diagnostic code")
        return value


class WorkerHeartbeat(Strict):
    worker_id: UUID
    version: Name
    capabilities: Annotated[
        list[Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{0,47}$")]], Field(max_length=32)
    ]
    applied_revision: Annotated[int, Field(ge=0)]
    gateway_status: Annotated[list[GatewayStatus], Field(max_length=128)]
    error_code: str | None = None
    _safe_code = field_validator("error_code")(GatewayStatus.safe_code.__func__)


class TrafficPeerSample(Strict):
    vpn_id: UUID
    last_handshake_at: TrafficTimestamp | None
    rx_bytes: UnsignedCounter
    tx_bytes: UnsignedCounter

    @field_validator("rx_bytes", "tx_bytes")
    @classmethod
    def unsigned_u64(cls, value):
        if int(value) > 18446744073709551615:
            raise ValueError("Traffic totals must be unsigned 64-bit decimal strings")
        return value


class TrafficSample(Strict):
    schema_version: Literal[1]
    plan_id: UUID
    counter_epoch: Annotated[
        str,
        Field(
            strict=True,
            min_length=36,
            max_length=36,
            pattern=r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$",
            json_schema_extra={"format": "uuid"},
        ),
    ]
    sampled_at: TrafficTimestamp
    sample_tick_ms: Annotated[int, Field(strict=True, ge=0, le=9007199254740991)]
    peers: Annotated[list[TrafficPeerSample], Field(max_length=MAX_TRAFFIC_PEERS)]

    @field_validator("schema_version", mode="before")
    @classmethod
    def integer_version(cls, value):
        if type(value) is not int:
            raise ValueError("Traffic schema_version must be the integer 1")
        return value

    @model_validator(mode="after")
    def peer_bounds(self):
        if len({peer.vpn_id for peer in self.peers}) != len(self.peers):
            raise ValueError("Traffic observations cannot contain duplicate VPNs")
        if any(
            peer.last_handshake_at is not None
            and peer.last_handshake_at
            > self.sampled_at + timedelta(seconds=TRAFFIC_CLOCK_SKEW_SECONDS)
            for peer in self.peers
        ):
            raise ValueError("A handshake cannot be after its observation window")
        return self

    def recent_at(self, now: float) -> bool:
        latest = datetime.fromtimestamp(now + TRAFFIC_CLOCK_SKEW_SECONDS, UTC)
        return (
            datetime.fromtimestamp(now - TRAFFIC_MAX_AGE_SECONDS, UTC) <= self.sampled_at <= latest
            and all(
                peer.last_handshake_at is None
                or peer.last_handshake_at <= latest
                for peer in self.peers
            )
        )


class TrafficSampleWithReceivedAt(TrafficSample):
    received_at: TrafficTimestamp

    def recent_at(self, now: float) -> bool:
        return (
            super().recent_at(now)
            and datetime.fromtimestamp(now - TRAFFIC_MAX_AGE_SECONDS, UTC)
            <= self.received_at <= datetime.fromtimestamp(now, UTC)
            and self.sampled_at <= self.received_at + timedelta(seconds=TRAFFIC_CLOCK_SKEW_SECONDS)
        )


class ClientHeartbeat(Strict):
    device_id: UUID
    plan_id: UUID | None = None
    state: Literal[
        "disconnected",
        "provisioning",
        "connecting",
        "connected",
        "degraded",
        "conflict",
        "authorization_expired",
        "worker_unavailable",
        "failed",
        "simulation",
    ]
    last_handshake_at: datetime | None = None
    bytes_sent: Annotated[int | None, Field(ge=0)] = None
    bytes_received: Annotated[int | None, Field(ge=0)] = None
    traffic: TrafficSample | None = None

    @field_validator("last_handshake_at")
    @classmethod
    def aware(cls, value):
        if value is not None and value.tzinfo is None:
            raise ValueError("An explicit UTC offset is required")
        return value


    @model_validator(mode="after")
    def traffic_plan(self):
        if self.traffic is not None and self.plan_id != self.traffic.plan_id:
            raise ValueError("Traffic must reference the heartbeat's plan")
        return self


class NetworkActivityDevice(Strict):
    id: UUID
    name: Annotated[str, Field(max_length=80)]
    platform: Annotated[str, Field(max_length=16)]
    status: Annotated[str, Field(max_length=16)]
    last_seen_at: datetime | None
    reported_state: Annotated[str | None, Field(max_length=32)]
    traffic: TrafficSampleWithReceivedAt | None


class NetworkActivityVPN(Strict):
    id: UUID
    name: Annotated[str, Field(max_length=80)]
    worker_id: UUID
    status: Annotated[str, Field(max_length=16)]
    country_code: Annotated[str | None, Field(max_length=2)]
    city: Annotated[str | None, Field(max_length=80)]


class NetworkActivityPlan(Strict):
    id: UUID
    device_id: UUID
    revision: int
    status: Annotated[str, Field(max_length=32)]
    is_safe: bool
    lease_until: datetime | None
    selected_configurations: Annotated[list[UUID], Field(max_length=64)]
    vpn_ids: Annotated[list[UUID], Field(max_length=MAX_TRAFFIC_PEERS)]
    previous_plan_id: UUID | None


class NetworkActivity(Strict):
    schema_version: Literal[1] = 1
    generated_at: datetime
    poll_after_seconds: Literal[10] = 10
    traffic_source: Literal["device_wireguard"] = Field(
        default="device_wireguard",
        description="Authenticated device self-report, not verified resource connectivity.",
    )
    reachability: Literal["unchecked"] = "unchecked"
    truncated: bool
    devices: Annotated[list[NetworkActivityDevice], Field(max_length=MAX_ACTIVITY_DEVICES)]
    vpns: Annotated[list[NetworkActivityVPN], Field(max_length=MAX_ACTIVITY_VPNS)]
    plans: Annotated[list[NetworkActivityPlan], Field(max_length=MAX_ACTIVITY_PLANS)]


T = TypeVar("T")


class Items(Strict, Generic[T]):
    items: list[T]


class Catalog(Strict):
    vpns: list[dict]


class Meta(Strict):
    product: Literal["Linklet"] = "Linklet"
    schema_version: Literal[1] = 1
    plan_signing_public_key: str
    key_id: str
    worker_url: str


class WorkerEnrollResult(Strict):
    worker_id: UUID
    organization_id: UUID
    certificate_pem: str
    ca_certificate_pem: str
    worker_url: str


class WorkerTokenResult(Strict):
    token: str
    expires_at: datetime
    organization_id: UUID


class EntityPublic(Strict):
    id: UUID
    organization_id: UUID
    status: str
    created_at: datetime


class AdminUser(Strict):
    id: UUID
    user_id: UUID
    organization_id: UUID
    email: str
    display_name: str
    email_verified: bool
    mfa_enabled: bool
    role: Role
    status: str
    created_at: datetime


class GroupPublic(EntityPublic):
    name: str
    user_ids: list[UUID]


class VPNPublic(EntityPublic):
    name: str
    worker_id: UUID
    country_code: str
    city: str
    endpoint: str
    interface_name: str
    listen_port: int
    server_address: str
    server_public_key: str | None
    public_key_confirmed: bool


class ConfigurationPublic(EntityPublic):
    name: str
    vpn_id: UUID
    resource_ids: list[UUID]


class ResourcePublic(EntityPublic):
    name: str
    vpn_id: UUID
    destination: str
    protocol: Protocol
    port_from: int | None
    port_to: int | None


class GrantPublic(EntityPublic):
    subject_type: str
    subject_id: UUID
    configuration_id: UUID
    valid_from: datetime | None
    valid_until: datetime | None


class PolicyPublic(EntityPublic):
    subject_type: str
    subject_id: UUID
    resource_id: UUID
    action: Literal["allow", "deny"]
    protocol: Protocol
    port_from: int | None
    port_to: int | None


class AuditPublic(Strict):
    id: UUID
    organization_id: UUID
    actor_user_id: UUID | None
    actor_worker_id: UUID | None
    action: str
    object_type: str
    object_id: UUID | None
    data: dict
    created_at: datetime


class CatalogResource(Strict):
    id: UUID
    name: str
    destination: str
    protocol: Protocol
    port_from: int | None
    port_to: int | None


class CatalogConfiguration(Strict):
    id: UUID
    name: str
    resources: list[CatalogResource]


class CatalogVPN(Strict):
    id: UUID
    name: str
    country_code: str
    city: str
    configurations: list[CatalogConfiguration]


class AuthorizedCatalog(Strict):
    vpns: list[CatalogVPN]
