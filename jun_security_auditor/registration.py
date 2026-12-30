"""Explicitly enabled, owner-operated local scope registration."""
import json
import os
import tempfile
from pathlib import Path
from pydantic import BaseModel, ConfigDict, Field, StrictBool
from .scope import load_scope, parse_url
from .local import read_regular

MAX_SCOPE = 1024 * 1024

class Registration(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_id: str = Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    authorized: StrictBool
    url: str | None = Field(default=None, max_length=2048)
    source: str | None = Field(default=None, max_length=4096)
    dependency_report: str | None = Field(default=None, max_length=4096)
    kev_catalog: str | None = Field(default=None, max_length=4096)
    loopback: StrictBool = False

class RegistrationConflict(ValueError):
    pass

class ScopeRegistry:
    def __init__(self, path: Path, root: Path):
        self.path = path.absolute()
        self.root = root.resolve(strict=True)
        if not self.root.is_dir() or self.path.is_symlink():
            raise ValueError("Invalid registration configuration")
        self.snapshot = read_regular(self.path, MAX_SCOPE)
        self.targets = load_scope(self.path)
        for target in self.targets.values():
            self.authorize_paths(target)
        if read_regular(self.path, MAX_SCOPE) != self.snapshot:
            raise RegistrationConflict("Scope changed; restart dashboard")

    def authorize_paths(self, target):
        # Check at load/registration and immediately before a scan.
        for path, directory in ((target.source, True), (target.dependency_report, False), (target.kev_catalog, False)):
            if path is None:
                continue
            resolved = path.resolve(strict=True)
            if not resolved.is_relative_to(self.root) or not (resolved.is_dir() if directory else resolved.is_file()):
                raise ValueError("Configured path outside approved root or unavailable")

    def _path(self, value, directory):
        if not value or not value.strip():
            raise ValueError("Empty path")
        supplied = Path(value)
        if supplied.is_absolute():
            raise ValueError("Registration requires paths relative to the approved root")
        resolved = (self.root / supplied).resolve(strict=True)
        if not resolved.is_relative_to(self.root):
            raise ValueError("Path outside approved root")
        if not (resolved.is_dir() if directory else resolved.is_file()):
            raise ValueError("Incorrect path kind")
        if not directory and resolved.suffix.lower() != ".json":
            raise ValueError("Evidence must be a JSON file")
        return str(resolved)

    def add(self, registration):
        if registration.authorized is not True:
            raise ValueError("Explicit target authorization required")
        if registration.target_id in self.targets:
            raise RegistrationConflict("Target identifier already exists")
        entry = {"authorized": True}
        if registration.url is not None:
            parse_url(registration.url)
            entry["url"] = registration.url
            entry["loopback"] = registration.loopback
        elif registration.loopback:
            raise ValueError("Loopback requires a URL")
        for key in ("source", "dependency_report", "kev_catalog"):
            value = getattr(registration, key)
            if value is not None:
                entry[key] = self._path(value, key == "source")
        if not any(key in entry for key in ("url", "source", "dependency_report")):
            raise ValueError("Target needs URL, source or dependency report")
        if read_regular(self.path, MAX_SCOPE) != self.snapshot:
            raise RegistrationConflict("Scope changed; restart dashboard")
        data = json.loads(self.snapshot)
        data["targets"][registration.target_id] = entry
        payload = (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode()
        if len(payload) > MAX_SCOPE:
            raise ValueError("Scope size limit exceeded")
        temp = None
        try:
            with tempfile.NamedTemporaryFile(dir=self.path.parent, prefix=".jun-scope-", delete=False) as file:
                temp = Path(file.name)
                file.write(payload)
                file.flush()
                os.fsync(file.fileno())
            updated = load_scope(temp)
            for target in updated.values():
                self.authorize_paths(target)
            if read_regular(self.path, MAX_SCOPE) != self.snapshot:
                raise RegistrationConflict("Scope changed; restart dashboard")
            os.replace(temp, self.path)
            temp = None
            self.snapshot = payload
            self.targets = updated
            return updated
        finally:
            if temp is not None:
                temp.unlink(missing_ok=True)

def initialize_scope(path: Path):
    path = path.absolute()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink():
        raise ValueError("Scope may not be a symlink")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        read_regular(path, MAX_SCOPE)
        return
    with os.fdopen(fd, "w", encoding="utf-8") as file:
        json.dump({"targets": {}}, file)
