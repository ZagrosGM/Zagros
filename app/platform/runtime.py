"""Zagros platform runtime — dependency injection composition root.

Built once at application startup, stored on ``app.state.zagros`` and
injected into routers. Owns:

* persistence (engine/session factory, repositories, cipher),
* the multicore CoreManager (+ engines) booted from stored core state,
* portal / client-API / studio / dashboard services.

Schema ownership: Alembic. The runtime does NOT silently create tables —
``verify_schema()`` fails fast with an actionable message if the schema is
missing (run ``alembic upgrade head`` first).
"""
from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import logging
import os
import time

logger = logging.getLogger(__name__)

from app.adminapi.dashboard import DashboardService
from app.applicationapi.repository import ApplicationAuthRepository
from app.applicationapi.resource_service import ApplicationResourceService
from app.applicationapi.service import ApplicationAuthService
from app.applicationapi.tokens import ApplicationAccessTokenService
from app.clientapi.service import ClientApiService
from app.clientapi.tokens import SignedTokenService
from app.cores.manager import CoreManager
from app.cores.outbounds.manager import OutboundManager
from app.cores.registry import discover_builtin
from app.cores.routing.engine import RoutingEngine
from app.persistence import (
    SecretsCipher,
    SQLCoreStateStore,
    SQLDeviceStore,
    SQLOnlineDataAdapter,
    SQLPortalSettingsStore,
    SQLQuotaStore,
    SQLRefreshTokenStore,
    SQLSessionStore,
    SQLStudioStore,
    SQLUsageJournal,
    SQLBaselineStore,
    UserRepository,
    create_session_factory,
    derive_key,
)
from app.persistence.base import Base
from app.portal.service import PortalService
from app.studio.service import ConfigStudioService


class PlatformConfigError(RuntimeError):
    pass


async def _daemon_ready(driver) -> bool:
    """False when a live-only driver's daemon is not up yet (issue #5).

    Drivers that talk to a long-running daemon (SoftEther/vpncmd) expose
    ``daemon_ready_for_commands``: a free local process probe. Deferring
    without issuing commands avoids the boot-time vpncmd login burst that
    tripped SoftEther's rate limit on every start.
    """
    hook = getattr(driver, "daemon_ready_for_commands", None)
    if not callable(hook):
        return True
    try:
        return bool(await hook())
    except Exception:  # noqa: BLE001 — a probe failure must not block boot
        return True


def _normalize_legacy_cipher(protocol: str, settings: dict) -> dict:
    """Map pre-canonical Shadowsocks cipher names on account replay.

    3x-ui restores (and old archives) stored ``chacha20-poly1305``; the
    driver account models only accept ``chacha20-ietf-poly1305`` and the enum
    error deferred xray hydration forever ("could not reconcile in this boot
    phase" retried 9/30 times). Normalising at replay time converges the
    hydration, and the caller's write-back persists the canonical value so
    the row heals on disc too.
    """
    if not isinstance(settings, dict) or not settings.get("method"):
        return settings
    if str(protocol or "").lower() != "shadowsocks":
        return settings
    from app.models.proxy import canonical_ss_method

    canonical = (canonical_ss_method(settings["method"])
                 or "chacha20-ietf-poly1305")
    if canonical == settings["method"]:
        return settings
    # A NEW dict (never mutate the caller's row copy): the hydration
    # write-back compares against the raw value, so the repair must be
    # visible as a change, not be lost by in-place mutation.
    out = dict(settings)
    out["method"] = canonical
    return out


class PlatformRuntime:
    def __init__(self, *, database_url: str, master_secret: str,
                 client_token_ttl: int = 900) -> None:
        if not master_secret or len(master_secret) < 16:
            raise PlatformConfigError(
                "ZAGROS_SECRET_KEY is missing or shorter than 16 characters. "
                "Set it in your .env (see .env.example) — it protects stored "
                "credentials and sealed delivery."
            )
        self.database_url = database_url
        self.session_factory = create_session_factory(database_url)

        # persistence layer
        self.cipher = SecretsCipher.from_master_secret(master_secret)
        self.users = UserRepository(self.session_factory, self.cipher)
        self.core_state = SQLCoreStateStore(self.session_factory)
        self.quota = SQLQuotaStore(self.session_factory)
        self.baselines = SQLBaselineStore(self.session_factory)
        self.usage_journal = SQLUsageJournal(self.session_factory)
        self.devices = SQLDeviceStore(self.session_factory)
        self.sessions_store = SQLSessionStore(self.session_factory)
        self.refresh_tokens = SQLRefreshTokenStore(self.session_factory)
        self.portal_settings = SQLPortalSettingsStore(self.session_factory)
        from app.platform.backup_service import SQLBackupServiceStore

        self.backup_service = SQLBackupServiceStore(self.session_factory,
                                                    self.cipher)
        self.studio_store = SQLStudioStore(self.session_factory)
        # item 13: cross-core Host Settings entries (delivery expansion)
        from app.persistence.repositories import SQLCoreHostStore
        self.core_hosts = SQLCoreHostStore(self.session_factory)

        # multicore
        self.core_manager = CoreManager(store=self.core_state)
        discover_builtin()
        from app.cores.routing.policy import PolicyRoutingManager

        self.policy_router = PolicyRoutingManager(
            self.core_manager, identity_provider=self._policy_identities)
        self.routing_engine = RoutingEngine(
            self.core_manager, policy_router=self.policy_router)
        self.outbound_manager = OutboundManager(
            self.core_manager, policy_router=self.policy_router)
        from app.platform.subscription_listener import SubscriptionListenerManager

        self.subscription_listener = SubscriptionListenerManager()
        from app.platform.bandwidth import BandwidthLimiter

        self.bandwidth = BandwidthLimiter(self)
        # Xray authenticates with immutable legacy emails (legacy-id.username),
        # but its SO_MARK must use the canonical platform user ID used by every
        # other Core and by BandwidthLimiter. The runtime exists before ASGI
        # startup, so the first Xray config already receives this provider.
        try:
            from app import xray

            xray.config.bandwidth_user_id_provider = self._bandwidth_ids_by_username
        except Exception:  # noqa: BLE001 — minimal/unit runtimes may omit legacy xray
            logger.exception("cannot attach canonical Xray bandwidth identity provider")

        # data adapters + services
        self.online_data = SQLOnlineDataAdapter(
            self.session_factory, self.users, self.quota, self.core_manager
        )
        self.portal = PortalService(self.online_data, self.portal_settings,
                                    host_store=self.core_hosts)
        token_secret = hashlib.sha256(
            b"zagros/client-tokens/v1|" + self.cipher._key
        ).digest()
        self.tokens = SignedTokenService(token_secret, ttl_seconds=client_token_ttl)
        # per-user subscription-token rotation markers (portal URLs die on rotate)
        from app.persistence.repositories import SQLSettingsKV
        self.kv = SQLSettingsKV(self.session_factory)
        from app.clientapi.stores import InMemoryConnectTokenStore

        self.client_api = ClientApiService(
            self.online_data, self.refresh_tokens, InMemoryConnectTokenStore(),
            self.tokens,
        )
        # Application API secrets are purpose-separated from legacy client
        # tokens and core-account encryption. The database sees only encrypted
        # Application private keys and one-way identifier/token hashes.
        self.application_key_cipher = SecretsCipher(derive_key(
            master_secret, info=b"zagros/application-keys/v1"))
        self.application_auth_repository = ApplicationAuthRepository(
            self.session_factory, self.application_key_cipher,
            derive_key(master_secret, info=b"zagros/application-identifiers/v1"),
            SecretsCipher(derive_key(
                master_secret, info=b"zagros/application-leases/v1")),
        )
        self.application_access_tokens = ApplicationAccessTokenService(
            derive_key(master_secret, info=b"zagros/application-access-tokens/v1"),
            ttl_seconds=min(300, client_token_ttl),
        )
        self.application_auth = ApplicationAuthService(
            self.application_auth_repository, self.application_access_tokens)
        self.application_resources = ApplicationResourceService(
            self.application_auth, self.application_auth_repository,
            self.online_data)
        from app.applicationapi.connection_service import ApplicationConnectionService

        self.application_connections = ApplicationConnectionService(
            self.application_auth, self.application_auth_repository,
            self.online_data, self)
        # White-label build system: SQL truth + RQ dispatch + file store.
        # Build credentials get their own purpose-separated data key; the
        # queue/store degrade honestly when Redis/dirs are not configured.
        from app.builder.artifacts import FileArtifactStore
        from app.builder.queue import BuildQueue
        from app.builder.repository import BuildRepository
        from app.builder.service import BuildService

        self.build_store = BuildRepository(
            self.session_factory,
            SecretsCipher(derive_key(
                master_secret, info=b"zagros/build-credentials/v1")))
        self.build_queue = BuildQueue.from_env()
        self.build_artifacts = FileArtifactStore.from_env()
        self.build_service = BuildService(
            self.build_store, self.build_queue, self.build_artifacts,
            signing_seed_resolver=(
                self.application_auth_repository.active_signing_seed))
        # f-buildzero-1: keep the zero-touch local build worker enrollable —
        # the compose-managed worker container enrolls from this token file.
        self.build_service.ensure_local_worker_bootstrap("/var/lib/zagros")
        self.studio = ConfigStudioService(self.studio_store)
        self.dashboard = DashboardService(
            self.core_manager,
            user_stats=_RuntimeUserStats(self.session_factory),
            usage_provider=_RuntimeUsageByCore(self.session_factory),
            node_provider=_RuntimeNodeProvider(self.session_factory),
            routing_engine=self.routing_engine,
            outbound_manager=self.outbound_manager,
            # The legacy DeviceStore historically held source-IP identities.
            # Monitoring reads strict subscription_devices instead, so IPs
            # are never counted or presented as HWIDs.
        )

    @classmethod
    def from_env(cls) -> "PlatformRuntime":
        import os

        # Compose only MOUNTS the .env file; merge it here so the runtime
        # sees the file's values even though nothing is injected into the
        # container environment (real env vars still win, file never
        # overrides). Idempotent — see app/env_loader.py.
        from app.env_loader import load_zagros_env

        load_zagros_env()

        url = (os.environ.get("ZAGROS_DATABASE_URL")
               or os.environ.get("SQLALCHEMY_DATABASE_URL")
               or "sqlite:///zagros.db")
        secret = os.environ.get("ZAGROS_SECRET_KEY", "")
        # f-sessttl-1: client access tokens were hardwired to 900s, forcing a
        # token refresh every 15 minutes — on flaky mobile networks each
        # refresh is a logout risk (rotation race). Default raised to 12h and
        # configurable; ZAGROS_CLIENT_TOKEN_TTL is in seconds.
        try:
            client_ttl = int(os.environ.get("ZAGROS_CLIENT_TOKEN_TTL", "43200"))
        except ValueError:
            client_ttl = 43200
        return cls(database_url=url, master_secret=secret,
                   client_token_ttl=client_ttl)

    def _bandwidth_ids_by_username(self, usernames: list[str]) -> dict[str, int]:
        """Resolve Xray legacy identities to canonical platform User IDs."""
        from sqlalchemy import select
        from app.persistence.models import UserModel

        wanted = {str(value) for value in usernames if str(value)}
        if not wanted:
            return {}
        with self.session_factory() as session:
            rows = session.execute(
                select(UserModel.id, UserModel.username).where(
                    UserModel.username.in_(wanted))
            ).all()
        return {str(username): int(user_id) for user_id, username in rows}

    def _policy_identities(self, names: list[str]) -> dict[str, tuple[int, int]]:
        """Allocate/read stable table+mark ids in one SQL transaction."""
        from sqlalchemy import select

        from app.cores.routing.policy import PolicyRoutingManager
        from app.persistence.models import RoutingDomainModel

        wanted = sorted(set(str(name) for name in names if str(name)))
        with self.session_factory() as session:
            rows = session.execute(select(RoutingDomainModel)).scalars().all()
            mapping = {row.outbound_name: (int(row.table_id), int(row.fwmark))
                       for row in rows}
            used = {table for table, _mark in mapping.values()}
            for name in wanted:
                if name in mapping:
                    continue
                table_id = PolicyRoutingManager._table_for(name, used)  # noqa: SLF001
                used.add(table_id)
                session.add(RoutingDomainModel(
                    outbound_name=name, table_id=table_id, fwmark=table_id))
                mapping[name] = (table_id, table_id)
            session.commit()
        return {name: mapping[name] for name in wanted}

    # Background boot-retry tasks are held here so the event loop cannot
    # garbage-collect them mid-flight. One entry per boot; the set is tiny
    # and process-local on purpose.
    _bg_boot_tasks = set()

    @staticmethod
    def _log_boot_retry_outcome(task) -> None:
        """Done-callback: a background retry must never die silently."""
        try:
            task.result()
        except Exception as exc:  # noqa: BLE001 — boot served; log only
            logger.error("background boot retry failed: %s", exc)

    async def _retry_deferred_in_background(self, studio_pending: set[str],
                                            account_pending: set[str]) -> None:
        """Foreground-detached twin of the old inline retry block.

        Replays both deferred sets in the original order, then rewrites the
        boot report so ``zagros repair`` sees the FINAL verdict, not the
        pre-retry one the foreground boot wrote.
        """
        if studio_pending:
            studio_pending = await self._retry_deferred_boot_work(
                self._hydrate_studio_documents, studio_pending, label="studio")
        if account_pending:
            account_pending = await self._retry_deferred_boot_work(
                self._restore_core_accounts, account_pending, label="account")
        routing = set(getattr(self, "_boot_routing_deferred", set()) or set())
        if studio_pending or account_pending:
            logger.error(
                "boot deferred retry finished with unresolved cores: "
                "studio=%s account=%s", sorted(studio_pending),
                sorted(account_pending))
        else:
            logger.info("boot deferred retry finished: all cores reconciled")
        await self._write_boot_report(studio_pending, account_pending, routing)

    async def _retry_deferred_boot_work(
        self,
        operation,
        pending: set[str],
        *,
        label: str,
        attempts: int = 60,
        delay_seconds: float = 2.0,
    ) -> set[str]:
        """Bounded warm-up retries with backoff for live-control-plane cores.

        SoftEther can answer the first reachability probe while vpncmd user
        mutation still returns protocol error 2 for several seconds. A single
        immediate post-start replay left encrypted accounts deferred until an
        operator edited/reinstalled them. Retry only the already-deferred core
        set; successful engines are never touched twice.

        f-softsync-1: a fixed 30×2s (60s) window still gave up while a fresh
        SoftEther server was still creating its primary hub — the installer
        report "hub loses all users after restart" came from exactly that gap
        (the retry DID run, exhausted inside a minute, and locked every L2TP
        user out until a manual ``zagros sync``). The delay now backs off
        2s → 8s and the window is ~7 minutes: slow first-boot hub recovery
        completes on its own, while a truly dead core still stops retrying.
        """
        remaining = set(pending)
        for attempt in range(1, attempts + 1):
            if not remaining:
                break
            if attempt > 1 and delay_seconds > 0:
                # linear ramp 2s→8s, capped: keeps early attempts snappy
                # (typical daemon lag is seconds) without burning 60 spins
                # against a dead vpncmd channel.
                delay = min(2.0 + (attempt - 1) * 0.5, 8.0)
                await asyncio.sleep(delay)
            remaining = await operation(remaining)
            if not remaining:
                logger.info(
                    "%s reconciliation completed on warm-up attempt %d/%d",
                    label, attempt, attempts,
                )
                break
            logger.warning(
                "%s reconciliation still deferred after warm-up attempt %d/%d: %s",
                label, attempt, attempts, sorted(remaining),
            )
        return remaining

    async def boot_cores(self) -> None:
        await self.core_manager.boot()
        if "pptp" in self.core_manager.list_cores():
            driver = self.core_manager.get("pptp")
            doc = await self.studio_store.get_document("pptp")
            inbounds = (doc or {}).get("inbounds") or driver.settings.get("inbounds") or []
            if not inbounds:
                from app.cores.drivers.pptp.driver import DEFAULT_PPTP_INBOUND
                inbounds = [copy.deepcopy(DEFAULT_PPTP_INBOUND)]
                await self.studio_store.save_document("pptp", {"inbounds": inbounds})
                await self.core_manager.apply_studio_document("pptp", {"inbounds": inbounds})
        # Restore listener documents first, then replay encrypted account
        # desired state BEFORE start where the driver can work offline. This
        # closes the image-upgrade gap where a fresh driver instance had zero
        # users/peers: sing-box omitted old listeners, OpenVPN could not
        # authorize, and subscriptions became "unavailable" until a manual
        # sync/reinstall.
        studio_deferred = await self._hydrate_studio_documents()
        account_deferred = await self._restore_core_accounts()
        await self.core_manager.start_enabled()
        # Live-managed engines (SoftEther in particular) cannot apply Studio
        # or user state until their daemon is up. Retry only the operations
        # that honestly failed offline; successful config cores are not
        # restarted a second time.
        # Deferred retries must never hold the bind: one unreachable core
        # (SoftEther's daemon lagging the panel, a dead vpncmd channel) burned
        # 30x2s of FOREGROUND sleep per set on every start. A single
        # background task replays both sets and rewrites the boot report when
        # it lands; uvicorn serves immediately either way.
        if studio_deferred or account_deferred:
            task = asyncio.create_task(
                self._retry_deferred_in_background(
                    set(studio_deferred), set(account_deferred)),
                name="zagros-boot-deferred-retry",
            )
            task.add_done_callback(self._log_boot_retry_outcome)
            self._bg_boot_tasks.add(task)
        await self._attach_builtin_xray()
        # Xray is attached after add-on auto-start so CoreManager never starts
        # it twice. Its SQL Studio document must nevertheless be replayed: in
        # XRAY_JSON lived in the replaceable image layer, while the
        # complete accepted document already survived in SQL.
        if "xray" in self.core_manager.list_cores():
            studio_deferred |= await self._hydrate_studio_documents({"xray"})
            try:
                status = await self.core_manager.status("xray")
                from app.cores.types import CoreState

                if status.state is not CoreState.RUNNING:
                    await self.core_manager.start_core("xray")
            except Exception as exc:  # noqa: BLE001 — other cores still boot
                logger.error("built-in xray recovery/start failed: %s", exc)
            # Issue #13: the boot is the moment a newly-added inbound (created
            # while the panel was down, or by an upgrade that introduced one)
            # would otherwise auto-join every user of its protocol. Diff the
            # catalog against the seen set and exclude it from the users that
            # must not receive it; the first observation only seeds the set.
            try:
                from app.platform.provisioning import apply_new_inbound_exclusions

                await apply_new_inbound_exclusions(self, "xray")
            except Exception as exc:  # noqa: BLE001 — boot must not fail on this
                logger.warning("boot: new-inbound exclusion sweep failed: %s", exc)
        # Rules/outbounds are desired state just like Studio documents and
        # accounts. Older boots restored the latter two but silently forgot
        # the network graph, so every update/restart returned service traffic
        # to the master's eth0. Replay only after all source interfaces and
        # the built-in Xray adapter exist.
        routing_deferred = await self._hydrate_network_policy()
        try:
            await asyncio.to_thread(self.bandwidth.start)
        except Exception as exc:  # limiter already fail-closes affected accounts
            logger.critical("bandwidth limiter boot reconciliation failed: %s", exc)
            routing_deferred.add("bandwidth")
        self._boot_routing_deferred = set(routing_deferred)
        await self._write_boot_report(
            studio_deferred, account_deferred, routing_deferred)

    async def _hydrate_network_policy(self) -> set[str]:
        """Replay persisted outbounds + rules into native and kernel runtimes.

        The KV documents remain the compatibility source for,
 and. Deployment is deliberately after core boot:
        OpenVPN/WireGuard source interfaces and the sing-box binary must exist
        before policy domains/classifiers can be validated.
        """
        try:
            raw_outbounds = await self.kv.get_value("admin.outbounds.v1") or []
            raw_rules = await self.kv.get_value("admin.routing.rules.v1") or []
            if not raw_outbounds and not raw_rules:
                # Nothing was ever stored here. Deploying that emptiness used
                # to strip the routing graph of a RESTORED core configuration
                # (Marzban carries its rules inside xray_config.json, not in
                # this KV) — a restore looked complete until the next boot.
                # Absent desired state means "leave the engine alone".
                logger.info(
                    "network policy hydration: no persisted outbound/rule "
                    "documents — the running core configuration is left as is")
                return set()
            from app.cores.outbounds.repository import OutboundSecretCodec
            from app.cores.routing.model import RoutingRule

            outbounds = OutboundSecretCodec(getattr(self, "cipher", None)).decode(raw_outbounds)
            rules = [RoutingRule.model_validate(item) for item in raw_rules]
            for existing in list(self.outbound_manager.list()):
                self.outbound_manager.unregister(existing.name)
            for outbound in outbounds:
                self.outbound_manager.register(outbound)
            if await self._document_owns_routing(outbounds, rules):
                # The restored core document IS the deployed routing graph and
                # the stored rows are a mirror of it (see
                # ``app.platform.restore_policy``). Redeploying that mirror on
                # every boot would translate the document's own rules and
                # write a second, equivalent graph into the core's managed
                # store — drift without a behavioural gain, plus two core
                # restarts. Register them (the Outbounds/Routing pages and
                # ``routing/targets`` need the registry) and leave the core
                # configuration the restore applied.
                logger.info(
                    "network policy hydration: %d outbound(s) and %d rule(s) are "
                    "the mirror of the restored core document, which already "
                    "carries its own routing — registered for the panel pages, "
                    "not redeployed", len(outbounds), len(rules))
                return set()
            await self.outbound_manager.deploy()
            await self.routing_engine.deploy(rules, outbounds=outbounds)
            logger.info(
                "network policy hydration: restored %d outbound(s), %d rule(s)",
                len(outbounds), len(rules),
            )
            return set()
        except Exception as exc:  # noqa: BLE001 — report must fail closed
            logger.error("network policy hydration failed: %s", exc)
            return {"policy"}

    async def _document_owns_routing(self, outbounds, rules) -> bool:
        """True when the stored policy rows are only a mirror of the core document.

        A restored Marzban/3x-ui panel keeps outbounds and rules inside its own
        xray document; :mod:`app.platform.restore_policy` copies them into KV so
        the Outbounds/Routing pages are not blank. That mirror must not be
        *redeployed* over the document the restore applied: it is the same graph
        expressed twice, and the deploy would replace the document's rules with
        their translations and write a duplicate outbound set into the core's
        managed store.

        Only a pure mirror is skipped. As soon as the operator adds a row of
        their own (or edits a name), hydration deploys again exactly as before.
        """
        if not outbounds or not rules:
            return False
        from app.platform.restore_policy import MIRROR_PREFIX, RULE_PREFIX

        if not all(str(o.name).startswith(MIRROR_PREFIX) for o in outbounds):
            return False
        if not all(str(r.name).startswith(RULE_PREFIX) for r in rules):
            return False
        try:
            document = await self.studio_store.get_document("xray")
        except Exception:  # noqa: BLE001 — no studio store means no document
            return False
        return bool(((document or {}).get("routing") or {}).get("rules"))

    async def _write_boot_report(
        self, studio_deferred: set[str], account_deferred: set[str],
        routing_deferred: set[str] | None = None,
    ) -> None:
        """Persist one secret-free, atomic reconciliation verdict for host repair.

        The host CLI cannot introspect process-local driver state from another
        Python process. This report is emitted by the live panel *after* Studio,
        account replay and starts, allowing ``zagros repair`` to fail loudly on
        any enabled core that is still down without needing admin credentials.
        """
        try:
            statuses = await self.core_manager.status_all()
            payload = {
                "generated_at": int(time.time()),
                "studio_deferred": sorted(studio_deferred),
                "account_deferred": sorted(account_deferred),
                "routing_deferred": sorted(routing_deferred or set()),
                "cores": [
                    {
                        "id": status.core_id,
                        "enabled": bool(status.enabled),
                        "state": status.state.value,
                        "health": status.health.value,
                        "version": status.core_version,
                        "message": status.message,
                    }
                    for status in statuses
                ],
            }
            path = os.environ.get(
                "ZAGROS_BOOT_REPORT",
                "/var/lib/zagros/runtime-boot-report.json",
            )
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
            part = path + ".part"
            with open(part, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, sort_keys=True)
                fh.write("\n")
            os.chmod(part, 0o600)
            os.replace(part, path)
        except Exception as exc:  # noqa: BLE001 — report failure cannot kill panel
            logger.error("cannot write runtime boot report: %s", exc)

    async def _hydrate_studio_documents(
        self, core_ids: set[str] | None = None,
    ) -> set[str]:
        """Re-apply persisted studio documents into drivers BEFORE they start.

        Root fix: Studio documents live in SQL and drivers keep
        the applied result IN MEMORY — so a panel restart silently dropped
        every wizard-created listener the next time a core started (the old
        doc was re-applied only when somebody pressed Apply again). Xray is
        exempt: apply already persists XRAY_JSON on disk and its boot seed
        is that file. Every other enabled core gets its stored document
        pushed through the same strict apply path the wizard uses, so a core
        boots with EXACTLY the config the studio shows.

        A stored document that no longer applies (engine downgraded, stale
        fields) is logged LOUDLY and skipped — it must never abort panel
        boot; the surfaces the operator anyway (status/delivery) stay honest.
        """
        deferred: set[str] = set()
        for core_id in self.core_manager.list_cores():
            if core_ids is not None and core_id not in core_ids:
                continue
            try:
                driver = self.core_manager.get(core_id)
            except Exception:  # noqa: BLE001 — core vanished mid-boot
                continue
            hook = getattr(driver, "apply_studio_document", None)
            if hook is None:
                continue
            try:
                doc = await self.studio_store.get_document(core_id)
            except Exception as exc:  # noqa: BLE001
                logger.warning("studio hydration: cannot read document for %s: %s",
                               core_id, exc)
                deferred.add(core_id)
                continue
            if not doc:
                continue
            if not await _daemon_ready(driver):
                deferred.add(core_id)
                logger.info(
                    "studio hydration: %s daemon is not running yet — deferred "
                    "to the post-start retry (no vpncmd probe issued)", core_id)
                continue
            # A stored document with no inbounds is a truthful "nothing
            # configured" state, not a failure: retrying it 60 times only
            # produced a wall of errors for cores the operator never wired up.
            if isinstance(doc, dict) and doc.get("inbounds") == []:
                logger.info(
                    "studio hydration: %s has no configured inbounds — nothing "
                    "to restore", core_id)
                continue
            try:
                before = copy.deepcopy(doc)
                normalizer = getattr(driver, "normalize_studio_document", None)
                if callable(normalizer):
                    normalized = normalizer(doc)
                    if normalized is not None:
                        doc = normalized
                await self.core_manager.apply_studio_document(core_id, doc)
                if doc != before:
                    await self.studio_store.save_document(core_id, doc)
                    logger.warning(
                        "studio hydration: %s legacy document normalized and persisted",
                        core_id,
                    )
                logger.info("studio hydration: %s restored from persisted document", core_id)
            except Exception as exc:  # noqa: BLE001
                deferred.add(core_id)
                logger.error(
                    "studio hydration: persisted document for %s could not "
                    "apply in this boot phase (%s) — it will be retried after "
                    "enabled daemons start; the stored document is unchanged.",
                    core_id, exc,
                )
        return deferred

    async def _restore_core_accounts(
        self, core_ids: set[str] | None = None,
    ) -> set[str]:
        """Replay every persisted non-Xray account into fresh driver memory.

        Core processes are not the desired-state database. Container/image
        replacement reconstructs driver objects, so users/peers/auth tables
        must be replayed from encrypted SQL on every boot. Drivers that can
        reconcile while stopped do so before Start; live-only drivers are
        returned for one post-start retry. Any credential repaired from an
        old incomplete row is written back even when the first phase fails.
        """
        deferred: set[str] = set()
        for core_id in self.core_manager.list_cores():
            if core_ids is not None and core_id not in core_ids:
                continue
            if not self.core_manager.is_enabled(core_id):
                continue
            try:
                rows = await asyncio.to_thread(
                    self.users.accounts_of_core, core_id, decrypt=True)
            except Exception as exc:  # noqa: BLE001
                logger.error("account hydration: cannot read %s accounts: %s",
                             core_id, exc)
                deferred.add(core_id)
                continue
            accounts = []
            originals: dict[str, tuple[bool, dict]] = {}
            for row in rows:
                try:
                    owner = await asyncio.to_thread(
                        self.users.get_user, int(row["user_id"]))
                except Exception as exc:  # noqa: BLE001
                    deferred.add(core_id)
                    logger.error(
                        "account hydration: owner lookup failed for %s/%s: %s",
                        core_id, row.get("account_id"), exc,
                    )
                    continue
                if owner is None:
                    logger.warning(
                        "account hydration: %s/%s has no owner row; skipped",
                        core_id, row["account_id"],
                    )
                    continue
                from app.cores.types import UserAccount

                stored_enabled = bool(row["enabled"])
                raw_settings = copy.deepcopy(row["settings"] or {})
                settings = _normalize_legacy_cipher(
                    str(row["protocol"]), raw_settings)
                account = UserAccount(
                    user_id=int(row["user_id"]),
                    username=str(owner.username),
                    account_id=str(row["account_id"]),
                    protocol=str(row["protocol"]),
                    enabled=stored_enabled and str(owner.status) == "active",
                    settings=settings,
                )
                from app.cores.drivers.mtproto.mtg_backend import is_web_protocol

                if is_web_protocol(account.protocol) or is_web_protocol(
                        account.settings.get("protocol") or account.settings.get("type")):
                    from app.platform.provisioning import _apply_mtproto_web_policy
                    _apply_mtproto_web_policy(owner, account)
                accounts.append(account)
                # ``before`` must be the RAW stored value: the write-back
                # below compares against it, so a repaired credential (e.g.
                # the canonicalised ss cipher) is persisted, not dropped.
                originals[account.account_id] = (
                    stored_enabled, copy.deepcopy(raw_settings))
            # Render/reconcile drivers replace their entire in-memory account
            # set. Include still-live Application leases so a panel restart or
            # normal user edit cannot silently erase device-scoped authority.
            lease_repository = getattr(
                self, "application_auth_repository", None)
            leases = ([] if lease_repository is None else
                      await asyncio.to_thread(
                          lease_repository.active_lease_accounts,
                          core_id=core_id, node_id=None))
            for lease in leases:
                owner = await asyncio.to_thread(self.users.get_user, lease.user_id)
                if owner is None:
                    continue
                accounts.append(UserAccount(
                    user_id=lease.user_id, username=lease.account_id,
                    account_id=lease.account_id, protocol=lease.protocol,
                    enabled=True, expire_at=lease.not_after,
                    settings=dict(lease.settings),
                ))
            try:
                driver = self.core_manager.get(core_id)
            except Exception:  # noqa: BLE001 — core vanished mid-boot
                driver = None
            if driver is not None and not await _daemon_ready(driver):
                deferred.add(core_id)
                logger.info(
                    "account hydration: %s daemon is not running yet — %d "
                    "account(s) deferred to the post-start retry (no vpncmd "
                    "probe issued)", core_id, len(accounts))
                continue
            try:
                await self.core_manager.sync_accounts(core_id, accounts)
                logger.info("account hydration: %s restored %d account(s)",
                            core_id, len(accounts))
            except Exception as exc:  # noqa: BLE001
                deferred.add(core_id)
                logger.error(
                    "account hydration: %s could not reconcile in this boot "
                    "phase (%s); it will be retried after daemon start",
                    core_id, exc,
                )
            finally:
                # Drivers may repair credentials in place before a later I/O
                # failure. Persist only real changes; do not churn ciphertext
                # for byte-identical rows on every reboot.
                for account in accounts:
                    if account.account_id not in originals:
                        continue  # lease credentials live in their own sealed table
                    stored_enabled, before = originals[account.account_id]
                    if account.settings == before:
                        continue
                    try:
                        await asyncio.to_thread(
                            self.users.upsert_core_account,
                            user_id=account.user_id,
                            core_id=core_id,
                            account_id=account.account_id,
                            protocol=account.protocol,
                            enabled=stored_enabled,
                            settings=account.settings,
                        )
                    except Exception as exc:  # noqa: BLE001
                        deferred.add(core_id)
                        logger.error(
                            "account hydration: repaired credentials for %s/%s "
                            "could not be persisted (%s)",
                            core_id, account.account_id, exc,
                        )
        return deferred

    async def _attach_builtin_xray(self) -> None:
        """Attach the panel's built-in xray engine as a protected core.

        Without this the platform CoreManager simply did not know "xray":
        every ``user_core_accounts`` mirror row the legacy bridge writes was
        discarded at materialization time ("core not enabled/loaded"), which
        made the multi-core portal & subscription come out EMPTY for the very
        protocols most users have. Attaching the real XrayDriver (legacy
        backend) makes xray first-class in delivery, catalog, status and
        routing — while the manager guard marks it non-removable and the
        usage recorder skips it (the legacy stack already accounts xray
        traffic; folding it again would double-count).

        Attached AFTER ``start_enabled`` on purpose: the legacy lifespan owns
        xray's boot-time process start; the manager must never auto-start it.
        An operator-persisted xray entry always wins over the auto-attach.
        """
        from app.cores.manager import BUILTIN_CORE_IDS

        for core_id in BUILTIN_CORE_IDS:
            if core_id in self.core_manager.list_cores():
                continue
            if core_id == "xray":
                from app.cores.drivers.xray.driver import XrayDriver

                driver = XrayDriver()
            else:  # pragma: no cover - future built-ins declare their driver here
                continue
            from app.cores.types import CoreState

            state = CoreState.STOPPED
            try:
                status = await driver.status()
                state = status.state
            except Exception:  # noqa: BLE001 — legacy stack not importable here
                logger.warning(
                    "built-in core '%s': status probe failed at boot; attaching "
                    "as STOPPED (delivery keeps working, health stays honest)",
                    core_id,
                )
            self.core_manager.attach(core_id, driver, enabled=True, state=state)
            logger.info("built-in core '%s' attached (state=%s).", core_id, state.value)

    def verify_schema(self) -> None:
        from sqlalchemy import inspect

        engine = self.session_factory.kw["bind"]
        existing = set(inspect(engine).get_table_names())
        required = set(Base.metadata.tables) - {"alembic_version"}
        missing = sorted(required - existing)
        if missing:
            raise PlatformConfigError(
                "Zagros schema is incomplete "
                f"(missing tables: {', '.join(missing)}). "
                "Run `alembic upgrade head` first — schema changes always go "
                "through Alembic, never through silent auto-creation."
            )


# ---------------------------------------------------------------------- #
# dashboard providers bound to SQL
# ---------------------------------------------------------------------- #

class _RuntimeUserStats:
    def __init__(self, session_factory) -> None:
        self._sf = session_factory

    async def user_totals(self) -> dict[str, int]:
        import asyncio
        from datetime import datetime, timedelta, timezone

        from sqlalchemy import func, select

        from app.persistence.models import UserModel

        def _sync() -> dict[str, int]:
            cutoff = datetime.now(timezone.utc) - timedelta(seconds=90)
            with self._sf() as s:
                total = s.scalar(select(func.count(UserModel.id))) or 0
                active = s.scalar(
                    select(func.count(UserModel.id)).where(UserModel.status == "active")
                ) or 0
                online = s.scalar(
                    select(func.count(UserModel.id)).where(UserModel.online_at >= cutoff)
                ) or 0
                return {"total": total, "active": active, "online": online}

        return await asyncio.to_thread(_sync)

    async def quota_alerts(self, *, ratio: float, limit: int):
        import asyncio

        from app.adminapi.dashboard import Alert, AlertSeverity
        from sqlalchemy import select

        from app.persistence.models import UserModel, UserUsageModel

        def _sync() -> list[tuple[str, float]]:
            with self._sf() as s:
                rows = s.execute(
                    select(UserModel.username, UserUsageModel.uplink_bytes,
                           UserUsageModel.downlink_bytes, UserModel.data_limit_bytes)
                    .join(UserUsageModel, UserUsageModel.user_id == UserModel.id)
                    .where(UserModel.data_limit_bytes.isnot(None))
                ).all()
                out = []
                for username, up, down, lim in rows:
                    if lim:
                        out.append((username, (up + down) / lim))
                return out

        alerts: list[Alert] = []
        for username, use_ratio in await asyncio.to_thread(_sync):
            if use_ratio >= ratio:
                alerts.append(Alert(
                    severity=(AlertSeverity.CRITICAL if use_ratio >= 1.0
                              else AlertSeverity.WARNING),
                    code="quota.nearly_full", target=username,
                    message=f"'{username}' used {use_ratio:.0%} of the data limit",
                ))
        alerts.sort(key=lambda a: a.severity.value)
        return alerts[:limit]


class _RuntimeUsageByCore:
    def __init__(self, session_factory) -> None:
        self._sf = session_factory

    async def usage_by_core(self) -> dict[str, tuple[int, int]]:
        import asyncio

        from sqlalchemy import func, select

        from app.persistence.models import UsageRecordModel

        # f-usagesum-1: the dashboard snapshot polls every 8s per open tab;
        # a full-journal SUM grows forever. usage_aggregates carries the same
        # totals (same-transaction fold) in one row per core — read those,
        # falling back to the journal only when the aggregate writer has not
        # run for any core yet.
        def _sync() -> dict[str, tuple[int, int]]:
            from app.persistence.models import UsageAggregateModel

            with self._sf() as s:
                rows = s.execute(
                    select(UsageAggregateModel.dimension,
                           UsageAggregateModel.uplink_bytes,
                           UsageAggregateModel.downlink_bytes)
                    .where(UsageAggregateModel.dimension.like("core:%"))
                ).all()
                if rows:
                    return {dim[len("core:"):]: (int(up), int(down))
                            for dim, up, down in rows}
                rows = s.execute(
                    select(UsageRecordModel.core_id,
                           func.sum(UsageRecordModel.uplink_bytes),
                           func.sum(UsageRecordModel.downlink_bytes))
                    .group_by(UsageRecordModel.core_id)
                ).all()
                return {core: (int(up or 0), int(down or 0)) for core, up, down in rows}

        return await asyncio.to_thread(_sync)


class _RuntimeNodeProvider:
    def __init__(self, session_factory) -> None:
        self._sf = session_factory

    async def node_states(self):
        import asyncio

        from app.adminapi.dashboard import NodeHealthView
        from sqlalchemy import select

        from app.persistence.models import NodeModel

        def _sync():
            with self._sf() as s:
                return [
                    NodeHealthView(node_id=r.id, name=r.name, address=r.address,
                                   status=r.status, last_seen=r.last_seen)
                    for r in s.execute(select(NodeModel)).scalars().all()
                ]

        return await asyncio.to_thread(_sync)
