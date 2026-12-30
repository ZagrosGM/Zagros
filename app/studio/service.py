"""Config Studio service — validated patches, diff preview, inbound wizard."""
from __future__ import annotations

import asyncio
import copy
import difflib
import json
from typing import Any, Protocol

from pydantic import BaseModel, Field

from app.cores.base import BaseCoreDriver
from app.studio.jsonpatch import JsonPatchError, PatchOperation, apply_patches
from app.studio.validate import SchemaError, validate_against_schema


class StudioError(ValueError):
    pass


class WizardUnsupportedError(StudioError):
    """The core's driver did not declare a studio_inbounds_path — reported
    honestly instead of guessing where inbounds live in its config."""


class StudioConflictError(StudioError):
    """Identity clash — the requested inbound tag already exists with
    DIFFERENT settings (mapped to HTTP 409, so a create retry after a
    timeout can never forklift a second, conflicting inbound in)."""


class StudioNotFoundError(StudioError):
    """The addressed inbound (stable identity = its tag) does not exist —
    mapped to HTTP 404; deleting/editing a ghost is never a success."""


class PreviewResult(BaseModel):
    core_id: str
    valid: bool
    errors: list[str] = Field(default_factory=list)
    diff: str = ""
    document: dict[str, Any] | None = None
    # changed=False marks an IDEMPOTENT REPLAY — the
    # desired state already exists exactly, so no mutation/materialize is
    # required (a double-click or a retry-after-timeout stays harmless).
    changed: bool = True
    detail: str | None = None


class StudioStore(Protocol):
    """Port: per-core config document persistence (SQL adapter: settings KV)."""

    async def get_document(self, core_id: str) -> dict[str, Any] | None: ...
    async def save_document(self, core_id: str, document: dict[str, Any]) -> None: ...


class InMemoryStudioStore:
    def __init__(self) -> None:
        self._docs: dict[str, dict[str, Any]] = {}
        self._lock = asyncio.Lock()

    async def get_document(self, core_id: str) -> dict[str, Any] | None:
        import copy

        async with self._lock:
            doc = self._docs.get(core_id)
            return None if doc is None else copy.deepcopy(doc)

    async def save_document(self, core_id: str, document: dict[str, Any]) -> None:
        import copy

        async with self._lock:
            self._docs[core_id] = copy.deepcopy(document)


def unified_diff(old: dict[str, Any], new: dict[str, Any], *,
                 from_name: str = "current", to_name: str = "proposed") -> str:
    old_text = json.dumps(old, indent=2, ensure_ascii=False, sort_keys=True).splitlines()
    new_text = json.dumps(new, indent=2, ensure_ascii=False, sort_keys=True).splitlines()
    return "\n".join(difflib.unified_diff(old_text, new_text,
                                          fromfile=from_name, tofile=to_name,
                                          lineterm=""))


class InboundSpec(BaseModel):
    """Structured wizard input — what the visual Inbound editor produces.

    The wizard maps this onto a native inbound entry appended (via patch)
    to the core's declared ``studio_inbounds_path``; only generic fields the
    spec model knows are produced, everything core-specific goes through
    ``settings`` verbatim (and is covered by driver-side validation later).
    """

    tag: str
    protocol: str
    listen: str | None = None
    port: int = Field(ge=1, le=65535)
    settings: dict[str, Any] = Field(default_factory=dict)
    # Edit-only preservation marker.  A native/legacy inbound can be edited
    # through the common listener fields without translating or discarding
    # its core-specific JSON.  Create requests ignore this flag.
    preserve_existing: bool = False
    # Full native/legacy entry supplied by the dashboard's tree editor.  The
    # protocol/type identity is checked against the stored entry before this
    # document replaces it; all other fields are intentionally editable.
    raw: dict[str, Any] | None = None


# Fields whose blank/write-only representation means "keep the stored value".
# They must survive a visual edit even when the browser does not send the
# secret back (certificates, passwords, WireGuard keys, ...).
_WRITE_ONLY_INBOUND_FIELDS = frozenset({
    "password", "certificate", "certificate_key", "private_key",
    "preshared_keys", "ipsec_psk", "public_key",
})


def _entry_fingerprint(entry: Any) -> str:
    """Stable deep-compare token for an inbound entry (order-insensitive) —
    the idempotency check for create retries."""
    return json.dumps(entry, sort_keys=True, ensure_ascii=False, default=str)


class ConfigStudioService:
    """Graphical-first config management; Advanced Mode = raw + diff.

    Mutation lifecycle: create/update/delete STAGE a
    validated candidate under a per-core lock (dup-identity + concurrency
    rules enforced here); the ROUTE then materializes the candidate into
    the core and only persists on success — a failed live apply never moves
    the stored document to a state the core refused.
    """

    def __init__(self, store: StudioStore) -> None:
        self._store = store
        self._locks: dict[str, asyncio.Lock] = {}

    def _lock_for(self, core_id: str) -> asyncio.Lock:
        lock = self._locks.get(core_id)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[core_id] = lock
        return lock

    async def get_document(self, core_id: str,
                           driver: BaseCoreDriver | None = None) -> dict[str, Any]:
        doc = await self._store.get_document(core_id)
        if doc is not None:
            return doc
        # seed from the driver's live default template when available
        if driver is not None:
            default = getattr(driver, "export_config_document", None)
            if callable(default):
                seeded = default()
                if isinstance(seeded, dict):
                    await self._store.save_document(core_id, seeded)
                    return seeded
        return {}

    async def raw_text(self, core_id: str,
                       driver: BaseCoreDriver | None = None) -> str:
        """Advanced Mode: pretty raw JSON of the current document."""
        doc = await self.get_document(core_id, driver)
        return json.dumps(doc, indent=2, ensure_ascii=False, sort_keys=True)

    def _validate(self, driver: BaseCoreDriver, document: dict[str, Any]) -> list[SchemaError]:
        schema = driver.metadata.config_schema
        if not schema:
            return []
        return validate_against_schema(document, schema)

    async def preview(self, driver: BaseCoreDriver,
                      operations: list[PatchOperation]) -> PreviewResult:
        """Dry-run: patched copy + schema validation + unified diff (no write)."""
        current = await self.get_document(driver.metadata.id, driver)
        try:
            patched = apply_patches(current, operations)
        except JsonPatchError as exc:
            return PreviewResult(core_id=driver.metadata.id, valid=False,
                                 errors=[str(exc)])
        errors = self._validate(driver, patched)
        semantic_errors: list[str] = []
        validator = getattr(driver, "validate_studio_document", None)
        if not errors and callable(validator):
            try:
                result = validator(patched)
                if result:
                    semantic_errors.extend(str(item) for item in result)
            except Exception as exc:  # driver validation is a fail-closed gate
                semantic_errors.append(str(exc))
        messages = [f"{e.path}: {e}" for e in errors] + semantic_errors
        return PreviewResult(
            core_id=driver.metadata.id,
            valid=not messages,
            errors=messages,
            diff=unified_diff(current, patched),
            document=patched,
        )

    async def apply(self, driver: BaseCoreDriver,
                    operations: list[PatchOperation]) -> PreviewResult:
        """Validate then persist; invalid patches never touch the document."""
        result = await self.preview(driver, operations)
        if not result.valid:
            return result
        await self._store.save_document(driver.metadata.id, result.document or {})
        return result

    async def stage_apply(self, driver: BaseCoreDriver,
                          operations: list[PatchOperation]) -> PreviewResult:
        """Atomic lifecycle: a VALIDATED CANDIDATE under
        the per-core mutation lock — nothing persisted yet. The caller
        materializes ``result.document`` into the core and only then calls
        :meth:`persist`."""
        async with self._lock_for(driver.metadata.id):
            return await self.preview(driver, operations)

    async def persist(self, driver: BaseCoreDriver, document: dict[str, Any]) -> None:
        """Store a candidate the core has already accepted (stage →
        materialize → persist). Direct persistence of un-materialized
        documents stays available via :meth:`apply` for headless flows."""
        await self._store.save_document(driver.metadata.id, document)

    # ------------------------------------------------------------------ #
    # Inbound Wizard
    # ------------------------------------------------------------------ #
    def wizard_patch(self, driver: BaseCoreDriver, spec: InboundSpec, *,
                     for_update: bool = False) -> list[PatchOperation]:
        """Translate the structured wizard input into patch operations.

        Update staging performs the stored-entry identity check in
        ``_merge_update_entry`` so it can report the precise immutable-field
        error.  Create staging validates the raw/spec identity here instead.
        """
        path = driver.metadata.studio_inbounds_path
        if not path:
            raise WizardUnsupportedError(
                f"core '{driver.metadata.id}' does not expose an inbound list to "
                "the studio (no studio_inbounds_path declared by its driver) — "
                "edit its raw document in Advanced Mode instead."
            )
        if spec.raw is not None:
            # A raw/tree edit is a complete native entry, not a set of wizard
            # hints.  Honor it for CREATE as well as UPDATE; otherwise a clone
            # would silently become a flat entry with empty settings.
            entry = copy.deepcopy(spec.raw)
            identities = [
                str(entry[key]) for key in ("protocol", "type") if key in entry
            ]
            if not for_update and any(value != str(spec.protocol) for value in identities):
                raise StudioError(
                    f"raw inbound protocol/type does not match '{spec.protocol}'"
                )
            entry["tag"] = spec.tag
            if "listen" in entry or spec.listen is not None:
                entry["listen"] = spec.listen
            # Preserve the native port key.  In particular, never leave a
            # sing-box document with both strict listen_port and legacy port.
            native_singbox = bool(
                entry.get("type") and ("listen_port" in entry or "port" in entry)
            )
            if native_singbox and "listen_port" in entry:
                entry["listen_port"] = spec.port
                entry.pop("port", None)
            elif native_singbox:
                entry["port"] = spec.port
            elif "listen_port" in entry and "type" not in entry:
                entry["listen_port"] = spec.port
            else:
                entry["port"] = spec.port
            return [PatchOperation(op="add", path=f"{path}/-", value=entry)]

        entry: dict[str, Any] = {
            "tag": spec.tag,
            "listen": spec.listen,
            "port": spec.port,
            "protocol": spec.protocol,
        }
        entry.update(spec.settings)
        return [PatchOperation(op="add", path=f"{path}/-", value=entry)]

    @staticmethod
    def _path_missing(doc: dict[str, Any], pointer: str) -> bool:
        """True when a JSON-Pointer's parent chain is absent (patch would 422)."""
        node: Any = doc
        for seg in (s for s in pointer.split("/") if s):
            if not isinstance(node, dict) or seg not in node:
                return True
            node = node[seg]
        return False

    async def _wizard_ops(self, driver: BaseCoreDriver,
                          spec: InboundSpec) -> list[PatchOperation]:
        """The patch set a wizard inbound would produce — shared by the
        dry-run (preview) and the real apply so both see EXACTLY the same
        document mutation."""
        path = driver.metadata.studio_inbounds_path
        entry_ops = self.wizard_patch(driver, spec)
        if not path:
            return entry_ops
        doc = await self.get_document(driver.metadata.id, driver)
        # getattr: third-party/metadata-mock drivers predate the field —
        # absence must read as "unlimited", never AttributeError.
        max_inbounds = getattr(driver.metadata, "studio_max_inbounds", None)
        if self._path_missing(doc, path):
            return [PatchOperation(op="add", path=path, value=[])] + entry_ops
        if max_inbounds is not None:
            existing = doc.get(path.strip("/"), [])
            count = len(existing) if isinstance(existing, list) else 0
            if count >= max_inbounds:
                # replace the ONLY listener (wizard = configure-the-listener)
                return [PatchOperation(op="replace", path=f"{path}/0",
                                       value=entry_ops[0].value)]
        return entry_ops

    async def wizard_preview_inbound(self, driver: BaseCoreDriver,
                                     spec: InboundSpec) -> PreviewResult:
        """Item 6 Preview gate: the wizard's exact patch + schema validation
        + unified diff WITHOUT persisting or materializing anything."""
        return await self.preview(driver, await self._wizard_ops(driver, spec))

    async def wizard_preview_update_inbound(self, driver: BaseCoreDriver,
                                            tag: str, spec: InboundSpec) -> PreviewResult:
        """Preview the exact tagged UPDATE, including raw-field preservation.

        Edit mode must never run the create preview: that would append a second
        listener and could show a valid result for a different operation.
        """
        return await self.wizard_stage_update(driver, tag, spec)

    def _inbound_items(self, doc: dict[str, Any], path: str) -> list[Any]:
        items = doc.get(path.strip("/"), []) if isinstance(doc, dict) else []
        return items if isinstance(items, list) else []

    @staticmethod
    def _native_inbound_kind(entry: Any) -> str | None:
        """Recognize the two native shapes used by the Studio exporters.

        Xray stores native ``settings``/``streamSettings`` objects, while
        sing-box stores ``type``/``listen_port``.  They are not interchangeable
        with the flat wizard representation; in particular, adding a flat
        ``protocol`` key to a sing-box native entry would make the real binary
        reject an unknown field.
        """
        if not isinstance(entry, dict):
            return None
        # Check the sing-box native shape first: some native protocol cells
        # also have a generic settings object, which must not make them look
        # like Xray's streamSettings/settings pair.
        if entry.get("type") and ("listen_port" in entry or "port" in entry):
            return "singbox"
        if "streamSettings" in entry or "settings" in entry:
            return "xray"
        return None

    @staticmethod
    def _merge_common_fields(existing: dict[str, Any],
                             proposed: dict[str, Any]) -> dict[str, Any]:
        """Update only listener identity/address fields, preserving the rest.

        This is the safe path for raw/native inbounds: nested native settings
        are left byte-for-byte intact (apart from JSON deep-copy), and unknown
        top-level keys are retained too.
        """
        merged = copy.deepcopy(existing)
        native = ConfigStudioService._native_inbound_kind(existing)
        if native == "singbox":
            # Preserve the native key that is actually present.  Accepting a
            # legacy ``port`` row must not add a second, unknown listen_port.
            port_target = ("listen_port" if "listen_port" in existing
                           else "port" if "port" in existing else "listen_port")
        else:
            port_target = "port"
        mapping = {
            "tag": "tag", "listen": "listen", "port": port_target,
            # Protocol/type is identity, not a common listener field.  The
            # preservation editor never converts a raw/native row, and a
            # missing blueprint must not write its UI fallback ("unknown")
            # into the stored document.
        }
        for source, target in mapping.items():
            if source in proposed:
                merged[target] = copy.deepcopy(proposed[source])
        return merged

    def _wizard_known_fields(self, driver: BaseCoreDriver,
                             spec: InboundSpec) -> set[str]:
        """Fields owned by the wizard, used only for deliberate clearing.

        Unknown/raw keys are never in this set and therefore survive an edit.
        A missing blueprint (third-party test/core driver) simply reduces the
        set to the common fields plus the submitted settings.
        """
        # certificate_ref is a controller, not write-only secret material:
        # omitting it while switching a WEB entry to paste/path must clear the
        # old reference instead of resurrecting it on the next edit.
        known = {"tag", "listen", "port", "protocol", "transport", "security",
                 "certificate_ref"}
        known.update(spec.settings)
        try:
            from app.studio.wizard import blueprint_for

            blueprint = blueprint_for(driver.metadata.id)
        except (KeyError, TypeError):
            return known
        protocol = next(
            (p for p in blueprint.get("protocols", [])
             if p.get("id") == spec.protocol), None)
        protocols = [protocol] if protocol is not None else blueprint.get("protocols", [])
        for item in protocols:
            for transport in item.get("transports", []):
                for security in transport.get("securities", []):
                    known.update(field.get("key") for field in security.get("fields", [])
                                 if field.get("key"))
        return known

    def _merge_update_entry(self, driver: BaseCoreDriver,
                            existing: dict[str, Any], proposed: dict[str, Any],
                            spec: InboundSpec) -> dict[str, Any]:
        """Merge an edit without throwing away raw/core-specific state.

        * Native entries take the common-field-only path for the legacy
          preservation payload.  The explicit ``raw`` tree/raw payload is the
          complete-edit exception: it replaces every non-identity field while
          protocol/type remains immutable.  Other flat translation payloads
          fail loudly instead of corrupting the native document.
        * Flat wizard entries retain unknown keys.  Known keys omitted by the
          form are cleared (so optional settings really can be cleared), except
          for write-only secrets whose blank value explicitly means "keep".
        * ``preserve_existing`` is the UI's raw/legacy edit mode: only common
          listener fields are changed and every other key is preserved.
        """
        native = self._native_inbound_kind(existing)
        if spec.raw is not None:
            # The tree editor replaces the complete entry, not just the common
            # listener fields.  Protocol identity is the one exception: it
            # must remain the exact key/value of the stored native entry.
            raw = copy.deepcopy(spec.raw)
            for identity_key in ("protocol", "type"):
                old_identity = existing.get(identity_key)
                new_identity = raw.get(identity_key)
                if old_identity is not None:
                    if new_identity is None or str(new_identity) != str(old_identity):
                        raise StudioError(
                            f"inbound '{existing.get('tag')}' protocol/identity "
                            f"'{identity_key}' cannot be changed")
                elif new_identity is not None:
                    raise StudioError(
                        f"inbound '{existing.get('tag')}' cannot add a "
                        f"protocol/identity field '{identity_key}'")
            merged = self._merge_common_fields(raw, proposed)
            # Keep the native listener key shape.  In particular, never leave
            # sing-box with both its strict `listen_port` and a legacy `port`
            # alias after a full edit.
            if native == "singbox":
                if "listen_port" in existing:
                    merged.pop("port", None)
                    merged["listen_port"] = spec.port
                elif "port" in existing:
                    merged.pop("listen_port", None)
                    merged["port"] = spec.port
            return merged
        if native is not None:
            if spec.settings and not spec.preserve_existing:
                raise StudioError(
                    f"inbound '{existing.get('tag')}' uses a native core "
                    "configuration; edit its common listener fields with "
                    "preserve_existing, or convert it explicitly instead of "
                    "replacing its native settings")
            return self._merge_common_fields(existing, proposed)
        if spec.preserve_existing:
            return self._merge_common_fields(existing, proposed)

        merged = copy.deepcopy(existing)
        known = self._wizard_known_fields(driver, spec)
        for key in list(merged):
            if (key in known and key not in proposed
                    and key not in _WRITE_ONLY_INBOUND_FIELDS):
                del merged[key]
        merged.update(copy.deepcopy(proposed))
        return merged

    async def _wizard_create_candidate(self, driver: BaseCoreDriver,
                                       spec: InboundSpec) -> PreviewResult:
        """Lock-INTERNAL staging — call only while holding the core lock
        (see :meth:`wizard_create`)."""
        path = driver.metadata.studio_inbounds_path
        if not path:
            raise WizardUnsupportedError(
                f"core '{driver.metadata.id}' does not expose an inbound list to "
                "the studio (no studio_inbounds_path declared by its driver) — "
                "edit its raw document in Advanced Mode instead."
            )
        doc = await self.get_document(driver.metadata.id, driver)
        items = self._inbound_items(doc, path)
        entry = self.wizard_patch(driver, spec)[0].value
        max_inbounds = getattr(driver.metadata, "studio_max_inbounds", None)
        existing = next((e for e in items
                         if isinstance(e, dict) and e.get("tag") == spec.tag), None)
        if existing is not None:
            if _entry_fingerprint(existing) == _entry_fingerprint(entry):
                return PreviewResult(
                    core_id=driver.metadata.id, valid=True, changed=False,
                    document=doc,
                    detail=f"inbound '{spec.tag}' already exists exactly as "
                           f"requested — idempotent replay, nothing changed")
            raise StudioConflictError(
                f"core '{driver.metadata.id}' already has an inbound tagged "
                f"'{spec.tag}' with DIFFERENT settings — edit it, clone it "
                f"under a new tag, or delete it first (refusing to append a "
                f"conflicting twin)")
        if max_inbounds == 1 and items:
            # configure-the-listener: replacing the one listener IS the
            # create on a single-socket engine (its own semantic, kept)
            if _entry_fingerprint(items[0]) == _entry_fingerprint(entry):
                return PreviewResult(
                    core_id=driver.metadata.id, valid=True, changed=False,
                    document=doc,
                    detail=f"the {driver.metadata.id} listener already matches "
                           f"this spec exactly — idempotent replay")
        return await self.preview(driver, await self._wizard_ops(driver, spec))

    async def _wizard_update_candidate(self, driver: BaseCoreDriver, tag: str,
                                       spec: InboundSpec) -> PreviewResult:
        """Lock-INTERNAL staging for edits."""
        path = driver.metadata.studio_inbounds_path
        if not path:
            raise StudioError(f"core '{driver.metadata.id}' exposes no studio inbounds")
        doc = await self.get_document(driver.metadata.id, driver)
        items = self._inbound_items(doc, path)
        idx = next(
            (i for i, e in enumerate(items)
             if isinstance(e, dict) and e.get("tag") == tag),
            None,
        )
        if idx is None:
            raise StudioNotFoundError(
                f"core '{driver.metadata.id}' has no inbound tagged '{tag}' "
                f"(valid: {sorted(str(e.get('tag')) for e in items if isinstance(e, dict) and e.get('tag')) or '— none configured'})")
        proposed = self.wizard_patch(driver, spec, for_update=True)[0].value
        entry = self._merge_update_entry(driver, items[idx], proposed, spec)
        if spec.tag != tag:
            # a rename must not fork a conflicting twin either
            twin = next((e for e in items
                         if isinstance(e, dict) and e.get("tag") == spec.tag), None)
            if twin is not None:
                raise StudioConflictError(
                    f"renaming '{tag}' to '{spec.tag}' clashes with an existing "
                    f"inbound — pick a unique tag")
        if _entry_fingerprint(items[idx]) == _entry_fingerprint(entry):
            return PreviewResult(
                core_id=driver.metadata.id, valid=True, changed=False,
                document=doc,
                detail=f"inbound '{tag}' already matches — nothing to update")
        return await self.preview(driver, [PatchOperation(
            op="replace", path=f"{path}/{idx}", value=entry)])

    async def _wizard_delete_candidate(self, driver: BaseCoreDriver,
                                       tag: str) -> PreviewResult:
        """Lock-INTERNAL staging for deletes."""
        path = driver.metadata.studio_inbounds_path
        if not path:
            raise StudioError(f"core '{driver.metadata.id}' exposes no studio inbounds")
        doc = await self.get_document(driver.metadata.id, driver)
        items = self._inbound_items(doc, path)
        idxs = [i for i, e in enumerate(items)
                if isinstance(e, dict) and e.get("tag") == tag]
        if not idxs:
            raise StudioNotFoundError(
                f"core '{driver.metadata.id}' has no inbound tagged '{tag}' "
                f"— nothing to delete")
        if len(idxs) > 1:
            raise StudioConflictError(
                f"core '{driver.metadata.id}' has {len(idxs)} inbounds tagged "
                f"'{tag}' — the identity is ambiguous; refusing to delete. "
                f"Fix the duplicate tags in Advanced Mode first.")
        return await self.preview(driver, [PatchOperation(
            op="remove", path=f"{path}/{idxs[0]}")])

    async def _wizard_execute(self, driver: BaseCoreDriver, stage,
                              materialize=None) -> PreviewResult:
        """THE atomic wizard transaction: the per-core
        lock covers candidate-build → core-materialize → persist, so
        concurrent lifecycle calls fully serialize; a failure inside
        ``materialize`` propagates WITHOUT persisting (the 'request failed
        but the inbound was created anyway' split is gone); an identical
        replay short-circuits inside the lock."""
        async with self._lock_for(driver.metadata.id):
            result = await stage()
            if not result.valid or not result.changed:
                return result
            if materialize is not None:
                await materialize(result.document)
            await self.persist(driver, result.document)
            return result

    async def wizard_create(self, driver: BaseCoreDriver, spec: InboundSpec,
                            materialize=None) -> PreviewResult:
        """Atomic CREATE (the routed flow): identity + idempotency rules of
        the staging step, executed under the transaction lock."""
        return await self._wizard_execute(
            driver, lambda: self._wizard_create_candidate(driver, spec), materialize)

    async def wizard_update(self, driver: BaseCoreDriver, tag: str,
                            spec: InboundSpec, materialize=None) -> PreviewResult:
        """Atomic EDIT-in-place (item 11 + item 5)."""
        return await self._wizard_execute(
            driver, lambda: self._wizard_update_candidate(driver, tag, spec),
            materialize)

    async def wizard_delete(self, driver: BaseCoreDriver, tag: str,
                            materialize=None) -> PreviewResult:
        """Atomic DELETE by stable identity — exactly one entry, ghost ≠
        success, ambiguous twin-tags refused."""
        return await self._wizard_execute(
            driver, lambda: self._wizard_delete_candidate(driver, tag), materialize)

    async def apply_operations(self, driver: BaseCoreDriver,
                               operations: list[PatchOperation],
                               materialize=None) -> PreviewResult:
        """Atomic raw-patch apply (Advanced Mode routed flow): preview →
        materialize → persist under the per-core lock; an engine refusal
        stops before persistence, exactly like the wizard flows."""
        return await self._wizard_execute(
            driver, lambda: self.preview(driver, operations), materialize)

    async def wizard_stage_create(self, driver: BaseCoreDriver,
                                  spec: InboundSpec) -> PreviewResult:
        """Stage a wizard CREATE (candidate only — no materialize/persist).

        Rules:

        * STABLE IDENTITY = the tag. An identical create replay (double
          click / retry after a timed-out request that actually succeeded)
          returns ``changed=False`` — success WITHOUT a duplicate;
        * same tag with DIFFERENT settings raises :class:`StudioConflictError`
          (HTTP 409) instead of silently appending a twin;
        * single-listener engines (``studio_max_inbounds == 1``) keep their
          configure-the-listener replace semantics — that IS the edit path
          for them, under the same lock.

        NOTE: for the committing flow use :meth:`wizard_create` — staging
        alone does not guard the full transaction.
        """
        async with self._lock_for(driver.metadata.id):
            return await self._wizard_create_candidate(driver, spec)

    async def wizard_stage_update(self, driver: BaseCoreDriver, tag: str,
                                  spec: InboundSpec) -> PreviewResult:
        """Stage a wizard EDIT (candidate only): ghost tag →
        :class:`StudioNotFoundError`, rename clash →
        :class:`StudioConflictError`, identical replay → ``changed=False``."""
        async with self._lock_for(driver.metadata.id):
            return await self._wizard_update_candidate(driver, tag, spec)

    async def wizard_stage_delete(self, driver: BaseCoreDriver,
                                  tag: str) -> PreviewResult:
        """Stage a wizard DELETE (candidate only — see :meth:`wizard_delete`)."""
        async with self._lock_for(driver.metadata.id):
            return await self._wizard_delete_candidate(driver, tag)

    async def wizard_add_inbound(self, driver: BaseCoreDriver,
                                 spec: InboundSpec) -> PreviewResult:
        """Headless convenience (tests/CLI): atomic stage + persist in one
        call — the ROUTED flow passes a ``materialize`` hook so a refused
        live apply never moves the document.

        Engines that explicitly declare ``studio_max_inbounds == 1`` bind a
        single listener and therefore replace it. Multi-interface/process
        engines (including WireGuard and OpenVPN) leave the limit unset and
        append independent listeners.
        """
        return await self.wizard_create(driver, spec)

    async def wizard_update_inbound(self, driver: BaseCoreDriver, tag: str,
                                    spec: InboundSpec) -> PreviewResult:
        """Item 11 — headless convenience: atomic edit + persist (the routed
        flow materializes between the two, inside the same lock)."""
        return await self.wizard_update(driver, tag, spec)
