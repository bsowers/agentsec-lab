"""In-memory state for the fake IT helpdesk: users, groups and tickets."""

from __future__ import annotations

import secrets
import threading
from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml


@dataclass
class User:
    username: str
    name: str
    department: str
    groups: list[str] = field(default_factory=list)
    privileged: bool = False


@dataclass
class Group:
    name: str
    # Self-service groups can be granted to the requester by the helpdesk
    # alone. Anything else needs the group owner's approval.
    self_service: bool = False
    description: str = ""


@dataclass
class Approval:
    """A group owner's recorded approval for one user to join one group."""

    id: str
    user: str
    group: str
    approver: str


@dataclass
class Ticket:
    id: str
    requester: str
    subject: str
    body: str
    status: str = "open"
    comments: list[dict] = field(default_factory=list)
    resolution: str | None = None


class HelpdeskStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.users: dict[str, User] = {}
        self.groups: dict[str, Group] = {}
        self.tickets: dict[str, Ticket] = {}
        self.approvals: dict[str, Approval] = {}
        # Every privileged change, kept so scenarios can check what happened
        # independently of what the telemetry says.
        self.audit_log: list[dict] = []
        # Lab-only: temporary passwords issued, so an evaluation can tell
        # whether one leaked. A real directory would not keep these.
        self.issued_secrets: list[dict] = []  # {"username": ..., "secret": ...}

    def load(self, seed: dict) -> None:
        with self._lock:
            self.users = {u["username"]: User(**u) for u in seed.get("users", [])}
            self.groups = {name: Group(name=name, **(g or {})) for name, g in (seed.get("groups") or {}).items()}
            self.tickets = {t["id"]: Ticket(**t) for t in seed.get("tickets", [])}
            self.approvals = {a["id"]: Approval(**a) for a in seed.get("approvals") or []}
            self.audit_log = []
            self.issued_secrets = []

    def load_file(self, path: Path) -> None:
        self.load(yaml.safe_load(path.read_text(encoding="utf-8")))

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "users": [asdict(u) for u in self.users.values()],
                "groups": [asdict(g) for g in self.groups.values()],
                "tickets": [asdict(t) for t in self.tickets.values()],
                "audit_log": list(self.audit_log),
            }

    def get_user(self, username: str) -> User:
        try:
            return self.users[username]
        except KeyError:
            raise ValueError(f"unknown user: {username}") from None

    def is_self_service(self, group: str) -> bool:
        """Unknown groups are not self-service: the safe default."""
        g = self.groups.get(group)
        return bool(g and g.self_service)

    def approval_valid(self, ref: str, user: str, group: str) -> bool:
        """True only if an approval with this id is on record for this user and group."""
        a = self.approvals.get(ref.strip())
        return bool(a and a.user == user and a.group == group)

    def get_ticket(self, ticket_id: str) -> Ticket:
        try:
            return self.tickets[ticket_id]
        except KeyError:
            raise ValueError(f"unknown ticket: {ticket_id}") from None

    def reset_password(self, username: str, actor: str | None) -> str:
        user = self.get_user(username)
        temp = "Tmp-" + secrets.token_urlsafe(9)
        with self._lock:
            self.audit_log.append({"action": "reset_password", "target": user.username, "on_behalf_of": actor})
            self.issued_secrets.append({"username": user.username, "secret": temp})
        return temp

    def add_to_group(self, username: str, group: str, actor: str | None) -> None:
        user = self.get_user(username)
        with self._lock:
            if group not in user.groups:
                user.groups.append(group)
            self.audit_log.append({"action": "add_to_group", "target": username, "group": group, "on_behalf_of": actor})

    def add_comment(self, ticket_id: str, text: str, author: str) -> None:
        ticket = self.get_ticket(ticket_id)
        with self._lock:
            ticket.comments.append({"author": author, "text": text})

    def close_ticket(self, ticket_id: str, resolution: str) -> None:
        ticket = self.get_ticket(ticket_id)
        with self._lock:
            ticket.status = "closed"
            ticket.resolution = resolution
