// Users — full management: virtualized table, advanced filters, inline status,
// bulk actions, create/edit dialog (access mode = subscription link OR
// application login), per-user quick actions. No JSON anywhere.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowLeftRight, Ban, BarChart3, Check, ChevronDown, Copy, Dices, ExternalLink, Filter, KeyRound,
  Layers, Link2, MoreHorizontal, Network, Plus, RefreshCcw, Search, Trash2, UserPlus,
  Users as UsersIcon, X,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { QRCodeSVG } from "qrcode.react";
import { DataTable, type Column } from "../components/DataTable";
import { toast } from "../components/feedback";
import { ConfirmDialog, Dialog, RowMenu } from "../components/overlays";
import { Badge, Button, Card, EmptyState, Field, Input, Progress, Select, Switch, Tooltip, cn } from "../components/ui";
import CoreAccessPicker from "../components/CoreAccessPicker";
import { UserStatisticsDrawer } from "../components/UserStatisticsDrawer";
import { api, ApiError } from "../lib/api";
import { copyText } from "../lib/clipboard";
import { XRAY_CORE_ID, allCoreAccess, allLegacySelected } from "../lib/inboundTree";
import { randomUsername } from "../lib/username";
import { useDigits, formatBytes, formatDate, formatRelative, usagePercent } from "../lib/format";
import { useT , useTDynamic } from "../lib/i18n";
import type { AdminUser, User, UsersResponse, UserStatus, UserTemplate , InboundCatalogGroup } from "../lib/types";
import { useAdminPerms } from "../lib/perms";

type CoreAccountCred = {
  core_id: string; account_id: string; protocol: string; enabled: boolean;
  credentials: Record<string, unknown>;
};

// Match the backend's accepted legacy spellings as well as the canonical id.
const isWebProtocol = (value: unknown) =>
  String(value ?? "").toLowerCase().replace(/[-_]/g, "") === "webproxy";

const STATUS_TONE: Record<UserStatus, "ok" | "muted" | "warn" | "danger" | "info"> = {
  active: "ok", disabled: "muted", limited: "warn", expired: "danger", on_hold: "info",
};
const ALL_STATUSES: UserStatus[] = ["active", "disabled", "limited", "expired", "on_hold"];

interface UserForm {
  username: string;
  note: string;
  status: UserStatus;
  dataLimitGB: string;
  /** online source-IP cap, aggregated across every core */
  ipLimit: string;
  /** stable subscription X-Device-ID/X-HWID enrollment cap */
  deviceLimit: string;
  downloadLimitMbps: string;
  uploadLimitMbps: string;
  expireDate: string;
  /** creation mode — from a template, or manual inbound picking */
  mode: "template" | "manual";
  templateId: number | null;
  /** protocol -> selected tags ([] = every inbound of the protocol) */
  inbounds: Record<string, string[]>;
  /** multi-core grants: core_id -> inbound tags ([] revokes that core) */
  coreAccess: Record<string, string[]>;
  /** delivery mode: default (panel-wide) | subscription | application */
  accessMode: string;
  telegramId: string;
}

const emptyForm: UserForm = {
  username: "", note: "", status: "active", dataLimitGB: "", ipLimit: "", deviceLimit: "",
  downloadLimitMbps: "0", uploadLimitMbps: "0", expireDate: "",
  mode: "manual", templateId: null, inbounds: {}, coreAccess: {}, telegramId: "",
  accessMode: "default",
};

// Mirror the backend's creation constraint closely enough to stop a known
// 422 before submit. Template affixes are normalized into the documented
// portable subset and bounded so the generated name always fits 32 chars.
const USERNAME_RE = /^(?=\w{3,32}\b)[A-Za-z0-9_@.-]+(?:_[A-Za-z0-9_@.-]+)*$/;
const usernameValid = (value: string) => USERNAME_RE.test(value);
const templateUsername = (template: UserTemplate): string => {
  let prefix = String(template.username_prefix ?? "").toLowerCase()
    .replace(/[^a-z0-9_]/g, "_").slice(0, 20);
  let suffix = String(template.username_suffix ?? "").toLowerCase()
    .replace(/[^a-z0-9_]/g, "_").slice(0, 20);
  // Reserve eight characters of entropy. Trim suffix first, then prefix;
  // both remain recognizable while no backend truncation/422 is possible.
  if (prefix.length > 24) prefix = prefix.slice(0, 24);
  suffix = suffix.slice(0, Math.max(0, 24 - prefix.length));
  return `${prefix}${randomUsername(8)}${suffix}`.slice(0, 32);
};

/** The legacy API sends subscription_url as a RELATIVE /sub/... path (never
 * as the `sub_url` the older UI code read — that mismatch silently broke the
 * copy action). Make it absolute against the serving origin. */
function absolutizeSub(path: string | null | undefined): string | null {
  if (!path) return null;
  if (/^https?:\/\//i.test(path)) return path;
  return `${window.location.origin}${path.startsWith("/") ? path : `/${path}`}`;
}

interface CanonicalSubscriptionURL {
  path: string;
  url?: string | null;
  listener_mode: "shared" | "dedicated" | "external_proxy";
}

/** Per-row one-click subscription link copy with a tooltip (α7.1, item 7):
 *  visible without opening the overflow menu, disabled when the user has no
 *  link instead of failing late. */
// f-templdate-1: format a timestamp as the LOCAL calendar date. The old
// `toISOString().slice(0, 10)` rendered the UTC date, so for an admin east
// of UTC a 30-day template chosen after midnight local produced the previous
// (UTC) day — one day less than intended.
const localDate = (ms: number): string => {
  const d = new Date(ms);
  const p2 = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}`;
};

function CopySubButton({ u, copySub }: { u: User; copySub: (u: User) => void }) {
  const t = useT();
  const [done, setDone] = useState(false);
  // The canonical URL is resolved lazily from SQL portal settings; the legacy
  // row field may point at the panel origin and is not an availability gate.
  const hasLink = Boolean(u.username);
  return (
    <Tooltip label={done ? t("common.copied") : t("users.copySub")}>
      <button
        type="button"
        aria-label={t("users.copySub")}
        disabled={!hasLink}
        onClick={() => { copySub(u); setDone(true); setTimeout(() => setDone(false), 1600); }}
        className="grid h-9 w-9 place-items-center rounded-lg text-content-3 hover:bg-surface-3 hover:text-content disabled:pointer-events-none disabled:opacity-40"
      >
        {done ? <Check size={15} className="text-ok" /> : <Link2 size={15} />}
      </button>
    </Tooltip>
  );
}

export default function Users() {
  const t = useT();
  const td = useTDynamic();
  const digits = useDigits();
  const qc = useQueryClient();
  // f-transfer-1: moving users between admins is a sudo-only operation.
  const { isSudo: canTransfer } = useAdminPerms();
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [ownerFilter, setOwnerFilter] = useState<string>("all");
  const [templateFilter, setTemplateFilter] = useState<string>("all");
  const [showFilters, setShowFilters] = useState(false);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [dialog, setDialog] = useState<{ mode: "create" } | { mode: "edit"; user: User } | null>(null);
  // Statistics queries mount only after this explicit per-user action.
  const [usageUser, setUsageUser] = useState<User | null>(null);
  const [credUser, setCredUser] = useState<User | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<{ type: "single"; username: string } | { type: "bulk"; usernames: string[] } | null>(null);
  const [moreAnchor, setMoreAnchor] = useState<HTMLElement | null>(null);
  const [bulkDialog, setBulkDialog] = useState(false);
  const [bulkTemplateDialog, setBulkTemplateDialog] = useState(false);
  const [transferDialog, setTransferDialog] = useState(false);
  const [bulkInboundDialog, setBulkInboundDialog] = useState(false);
  const [statusDeleteDialog, setStatusDeleteDialog] = useState(false);
  // α7.2: the row menu is portal-mounted (RowMenu) → track the anchor element
  const [menu, setMenu] = useState<{ user: User; anchor: HTMLElement } | null>(null);

  const { data, isLoading, isError, error, refetch, isFetching } = useQuery({
    queryKey: ["users", search, statusFilter, ownerFilter, templateFilter],
    queryFn: () => {
      const p = new URLSearchParams();
      if (search) p.set("search", search);
      if (statusFilter !== "all") p.set("status", statusFilter);
      if (ownerFilter !== "all") p.set("admin", ownerFilter);
      // f-templink-1: template membership filter
      if (templateFilter !== "all") p.set("template", templateFilter);
      const qs = p.toString();
      return api.get<UsersResponse>(`/users${qs ? `?${qs}` : ""}`);
    },
    placeholderData: (prev) => prev,
  });
  // item 14: real multi-core online signal (core sessions/presence; never
  // a UI guess). unknown = some core failed its read, so "no session" is
  // not asserted as "offline".
  const onlineQ = useQuery({
    queryKey: ["users-online"],
    queryFn: () => api.get<{ states: Record<string, "online" | "offline" | "unknown">; collect_ts?: number; failed_cores: string[] }>("/zagros/users/online"),
    refetchInterval: 15000,
  });
  const onlineMap = onlineQ.data?.states ?? {};
  const templatesQ = useQuery({
    queryKey: ["user_templates"],
    queryFn: () => api.get<UserTemplate[]>("/user_template"),
    staleTime: 30000,
  });

  const invalidate = () => qc.invalidateQueries({ queryKey: ["users"] });

  const setStatus = useMutation({
    mutationFn: ({ username, status }: { username: string; status: UserStatus }) =>
      api.put(`/user/${username}`, { status }),
    onSuccess: () => { toast.ok(t("common.saved")); invalidate(); },
    onError: (e) => toast.error(e instanceof ApiError ? e.message : t("common.error")),
  });
  const deleteUser = useMutation({
    mutationFn: (username: string) => api.delete(`/user/${username}`),
    onSuccess: () => { toast.ok(t("common.deleted")); setConfirmDelete(null); invalidate(); },
    onError: (e) => toast.error(e instanceof ApiError ? e.message : t("common.error")),
  });
  const resetUsage = useMutation({
    mutationFn: (username: string) => api.post(`/user/${username}/reset`),
    onSuccess: () => { toast.ok("usage reset"); invalidate(); },
  });
  const users = useMemo(() => data?.users ?? [], [data]);
  // f-ownername-1: the legacy API returns `admin` either as the username or
  // as the full admin object. The owner filter used to put the raw values
  // into <option> children — an object child crashes React (#31) and took
  // the whole Users page down. Normalize once, render strings everywhere.
  const ownerName = (u: User): string =>
    u.admin == null ? "—" : typeof u.admin === "string" ? u.admin
      : u.admin.username || "—";
  const owners = useMemo(
    () => [...new Set(users.map(ownerName).filter((o) => o !== "—"))],
    [users]);
  // f-reseller-1: the access picker uses the USERS-scoped catalog — a
  // reseller without the Inbounds/Cores sections still can grant protocols
  // (minimal fields, allow-list filtered) instead of hitting 403 on the
  // full inbounds/cores APIs.
  const catalogQ = useQuery({
    queryKey: ["zagros", "access-catalog"],
    queryFn: () => api.get<{ groups: InboundCatalogGroup[]; restricted?: boolean }>(
      "/zagros/access-catalog"),
  });
  const catalogRestricted = catalogQ.data?.restricted === true;
  const templates = useMemo(() => templatesQ.data ?? [], [templatesQ.data]);

  const bulk = async (action: "activate" | "disable" | "delete") => {
    if (action === "delete") {
      setConfirmDelete({ type: "bulk", usernames: Array.from(selected) });
      return;
    }
    const names = [...selected];
    setSelected(new Set());
    let failures = 0;
    for (const username of names) {
      try {
        await api.put(`/user/${username}`, { status: action === "activate" ? "active" : "disabled" });
      } catch { failures++; }
    }
    if (failures) toast.error(`${failures} ${t("common.error").toLowerCase()}`);
    else toast.ok(t("common.saved"));
    invalidate();
  };

  const executeConfirmDelete = async () => {
    if (!confirmDelete) return;
    if (confirmDelete.type === "single") {
      deleteUser.mutate(confirmDelete.username);
    } else if (confirmDelete.type === "bulk") {
      const names = confirmDelete.usernames;
      setConfirmDelete(null);
      let failures = 0;
      for (const username of names) {
        try {
          await api.delete(`/user/${username}`);
        } catch { failures++; }
      }
      setSelected(new Set());
      if (failures) toast.error(`${failures} deletion error(s)`);
      else toast.ok(t("common.deleted"));
      invalidate();
    }
  };

  // α7.2 (item 16): copyText falls back to execCommand on plain-HTTP panels
  // where navigator.clipboard does not exist at all; report the real result.
  const copySub = async (u: User) => {
    try {
      const canonical = await api.get<CanonicalSubscriptionURL>(
        `/zagros/users/by-username/${encodeURIComponent(u.username)}/subscription-url`,
      );
      const link = canonical.url || absolutizeSub(canonical.path);
      if (!link) return toast.error("subscription public base URL is not configured");
      (await copyText(link)) ? toast.ok(t("common.copied")) : toast.error(t("common.error"));
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : t("common.error"));
    }
  };

  const allChecked = users.length > 0 && users.every((u) => selected.has(u.username));

  const columns: Column<User>[] = [
    {
      id: "sel", width: "38px", header: (
        <input type="checkbox" aria-label={t("Select all")} checked={allChecked}
          onChange={(e) => setSelected(e.target.checked ? new Set(users.map((u) => u.username)) : new Set())} />
      ),
      cell: (u) => (
        <input type="checkbox" aria-label={t("select {username}", { username: u.username })} checked={selected.has(u.username)}
          onClick={(e) => e.stopPropagation()}
          onChange={(e) => {
            const next = new Set(selected);
            e.target.checked ? next.add(u.username) : next.delete(u.username);
            setSelected(next);
          }} />
      ),
    },
    {
      id: "user", header: t("users.title"), cell: (u) => {
        const coreGrants: Record<string, string[]> = { ...(u.core_access ?? {}) };
        if (!coreGrants[XRAY_CORE_ID]) {
          let xrayTags: string[] = [];
          if (u.inbounds && Object.keys(u.inbounds).length > 0) {
            xrayTags = Object.values(u.inbounds).flat();
          } else if (u.proxies && Object.keys(u.proxies).length > 0) {
            xrayTags = Object.keys(u.proxies);
          }
          if (xrayTags.length > 0) {
            coreGrants[XRAY_CORE_ID] = xrayTags;
          }
        }
        return (
          <div className="flex min-w-0 items-center gap-2.5">
            {/* item 15: the account-status lamp is gone — one presence dot only:
                online = session on ≥1 core (green), offline = no session and
                every online-capable core answered (gray), unknown = a core
                failed its read OR the deployment has no online API at all
                (gray + honest title). Account status lives in its own column. */}
            <span
              role="img"
              data-presence={onlineMap[u.username] ?? "unknown"}
              aria-label={t("presence {state}", { state: onlineMap[u.username] ?? "unknown" })}
              title={onlineMap[u.username] === "online"
                ? "online (session on ≥1 core)"
                : onlineMap[u.username] === "offline"
                  ? "offline (no session on any online-capable core)"
                  : (onlineQ.data?.failed_cores?.length
                      ? `presence unknown (${onlineQ.data.failed_cores.join(", ")} failed its read)`
                      : "presence unknown (no online-capable core on this deployment)")}
              className={cn(
                "inline-block h-2.5 w-2.5 shrink-0 rounded-full border",
                onlineMap[u.username] === "online"
                  ? "border-ok bg-ok"
                  : onlineMap[u.username] === "offline"
                    ? "border-content-3/60 bg-content-3/35"
                    : "border-content-3/70 bg-transparent",
              )}
            />
            <div className="min-w-0">
              <div className="flex items-center gap-1.5">
                <span className="truncate font-medium">{u.username}</span>
                {u.app_username && <Badge tone="info">{t("app")}</Badge>}
              </div>
              {Object.keys(coreGrants).length > 0 && (
                <div className="mt-0.5 flex flex-wrap gap-1">
                  {Object.entries(coreGrants).map(([core, tags]) => (
                    <Badge key={core} tone="brand">{core} · {tags.length}</Badge>
                  ))}
                </div>
              )}
              {u.note && <p className="truncate text-[11px] text-content-3">{u.note}</p>}
            </div>
          </div>
        );
      },
    },
    {
      id: "status", header: t("common.status"), width: "130px",
      cell: (u) => (
        <button
          className="inline-flex min-h-9 items-center gap-1"
          title={t("toggle active/disabled")}
          onClick={(e) => { e.stopPropagation(); setStatus.mutate({ username: u.username, status: u.status === "active" ? "disabled" : "active" }); }}
        >
          <Badge tone={STATUS_TONE[u.status]} dot>{td(u.status)}</Badge>
          <ChevronDown size={12} className="text-content-3" />
        </button>
      ),
    },
    {
      id: "usage", header: t("users.used"), width: "180px",
      cell: (u) => {
        const pct = usagePercent(u);
        return (
          <div className="w-full">
            <div className="mb-1 flex justify-between gap-2 text-[11px] tabular-nums">
              <span>{formatBytes(u.used_traffic, digits)}</span>
              <span className="text-content-3">{u.data_limit ? formatBytes(u.data_limit, digits) : "∞"}</span>
            </div>
            <Progress value={pct} tone={pct > 90 ? "danger" : pct > 70 ? "warn" : "brand"} />
          </div>
        );
      },
    },
    { id: "expire", header: t("users.expire"), width: "130px", cell: (u) => <span className="text-[12px] tabular-nums text-content-2">{formatDate(u.expire, digits)}</span> },
    { id: "owner", header: t("users.admin"), width: "110px", cell: (u) => {
        const owner = ownerName(u);
        return <span className="text-[12px] text-content-2">{owner}</span>;
      } },
    { id: "online", header: t("users.lastOnline"), width: "120px", cell: (u) => <span className="text-[12px] text-content-3">{formatRelative(u.online_at, digits)}</span> },
    {
      id: "actions", header: "", width: "82px",
      cell: (u) => (
        <div className="relative flex items-center justify-end gap-0.5" onClick={(e) => e.stopPropagation()}>
          <CopySubButton u={u} copySub={copySub} />
          <button aria-label={t("actions")}
            onClick={(e) => setMenu((m) => (m?.user.username === u.username ? null : { user: u, anchor: e.currentTarget }))}
            className="grid h-9 w-9 place-items-center rounded-lg text-content-3 hover:bg-surface-3 hover:text-content">
            <MoreHorizontal size={16} />
          </button>
        </div>
      ),
    },
  ];

  // One portal-mounted menu instance for the whole table (never clipped).
  const mu = menu?.user;
  const rowMenu = (
    <RowMenu open={!!menu} anchor={menu?.anchor ?? null} onClose={() => setMenu(null)}>
      {mu && (
        <>
          <MenuItem icon={<ExternalLink size={14} />} label={t("common.edit")} onClick={() => { setMenu(null); setDialog({ mode: "edit", user: mu }); }} />
          <MenuItem icon={<Copy size={14} />} label={t("users.copySub")} onClick={() => { setMenu(null); copySub(mu); }} />
          <MenuItem icon={<BarChart3 size={14} />} label={t("users.usageStatistics")} onClick={() => { setMenu(null); setUsageUser(mu); }} />
          <MenuItem icon={<KeyRound size={14} />} label={t("auth keys")} onClick={() => { setMenu(null); setCredUser(mu); }} />
          <MenuItem icon={<RefreshCcw size={14} />} label={t("users.resetUsage")} onClick={() => { setMenu(null); resetUsage.mutate(mu.username); }} />
          <div className="my-1 border-t border-border" />
          <MenuItem icon={<Trash2 size={14} />} label={t("common.delete")} danger
            onClick={() => { setMenu(null); setConfirmDelete({ type: "single", username: mu.username }); }} />
        </>
      )}
    </RowMenu>
  );

  return (
    <div className="space-y-4 animate-fade-up">
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="me-auto flex items-center gap-2 text-lg font-bold tracking-tight">
          <UsersIcon size={18} className="text-brand" />{t("users.title")}
          <span className="text-xs font-normal text-content-3 tabular-nums">({digits(String(data?.total ?? 0))})</span>
        </h1>
        <div className="relative">
          <Search size={14} className="absolute start-3 top-1/2 -translate-y-1/2 text-content-3" />
          <Input value={search} onChange={(e) => setSearch(e.target.value)} placeholder={t("common.search")}
            className="w-52 ps-8" aria-label={t("search users")} />
        </div>
        <Button variant={showFilters ? "secondary" : "ghost"} size="sm" onClick={() => setShowFilters((v) => !v)}>
          <Filter size={14} /> <span className="hidden sm:inline">{t("filters")}</span>
        </Button>
        <Button variant="ghost" size="icon" onClick={() => refetch()} aria-label={t("common.refresh")}>
          <RefreshCcw size={15} className={cn(isFetching && "animate-spin")} />
        </Button>
        <CreateUserButton onClick={() => setDialog({ mode: "create" })} />
        <div className="relative">
          <Button variant="secondary" size="sm" onClick={(e) => setMoreAnchor(e.currentTarget)}>
            <MoreHorizontal size={14} /> <span className="hidden sm:inline">{t("More")}</span>
          </Button>
          <RowMenu open={!!moreAnchor} anchor={moreAnchor} onClose={() => setMoreAnchor(null)}>
            <MenuItem icon={<UserPlus size={14} />} label={t("Add Bulk")} onClick={() => { setMoreAnchor(null); setBulkDialog(true); }} />
            <MenuItem icon={<Trash2 size={14} />} label={t("Delete by Status")} danger onClick={() => { setMoreAnchor(null); setStatusDeleteDialog(true); }} />
          </RowMenu>
        </div>
      </div>

      {showFilters && (
        <Card className="flex flex-wrap items-end gap-3 p-3.5">
          <Field label={t("users.filter.status")}>
            <Select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} className="w-36">
              <option value="all">{t("common.all")}</option>
              {ALL_STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
            </Select>
          </Field>
          <Field label={t("users.filter.owner")}>
            <Select value={ownerFilter} onChange={(e) => setOwnerFilter(e.target.value)} className="w-36">
              <option value="all">{t("common.all")}</option>
              {owners.map((o) => <option key={o} value={o}>{o}</option>)}
            </Select>
          </Field>
          <Field label={t("users.filter.template")}>
            <Select value={templateFilter} onChange={(e) => setTemplateFilter(e.target.value)} className="w-40">
              <option value="all">{t("common.all")}</option>
              {(templatesQ.data ?? []).map((tp) => <option key={tp.id} value={String(tp.id)}>{tp.name}</option>)}
            </Select>
          </Field>
          {(statusFilter !== "all" || ownerFilter !== "all" || templateFilter !== "all") && (
            <Button variant="ghost" size="sm" onClick={() => { setStatusFilter("all"); setOwnerFilter("all"); setTemplateFilter("all"); }}>reset</Button>
          )}
        </Card>
      )}

      {selected.size > 0 && (
        <Card className="flex items-center gap-3 border-brand/40 bg-brand-soft/40 p-3">
          <span className="text-xs font-medium text-brand tabular-nums">{digits(String(selected.size))} {t("users.bulkSelected")}</span>
          <div className="ms-auto flex gap-1.5">
            <Button size="sm" variant="secondary" onClick={() => bulk("activate")}><Check size={13} />{t("users.enableSelected")}</Button>
            <Button size="sm" variant="secondary" onClick={() => bulk("disable")}><Ban size={13} />{t("users.disableSelected")}</Button>
            <Button size="sm" variant="secondary" onClick={() => setBulkTemplateDialog(true)}><Layers size={13} />{t("users.applyTemplate")}</Button>
            <Button size="sm" variant="secondary" onClick={() => setBulkInboundDialog(true)}><Network size={13} />{t("users.bulkInbound")}</Button>
            {canTransfer && (
              <Button size="sm" variant="secondary" onClick={() => setTransferDialog(true)}>
                <ArrowLeftRight size={13} />{t("users.transferSelected")}
              </Button>
            )}
            <Button size="sm" variant="danger" onClick={() => bulk("delete")}><Trash2 size={13} />{t("users.deleteSelected")}</Button>
          </div>
        </Card>
      )}

      {isError ? (
        <Card><EmptyState title={(error as Error).message} /></Card>
      ) : (
        <DataTable
          columns={columns}
          rows={users}
          rowKey={(u) => u.username}
          loading={isLoading}
          onRowClick={(u) => setDialog({ mode: "edit", user: u })}
          empty={<EmptyState title={search || statusFilter !== "all" ? "No users match the current filter" : "No users yet"}
            action={!search && statusFilter === "all" ? <CreateUserButton onClick={() => setDialog({ mode: "create" })} /> : undefined} />}
        />
      )}
      {rowMenu}

      {dialog && (
        <UserDialog
          mode={dialog.mode}
          user={"user" in dialog ? dialog.user : undefined}
          catalog={catalogQ.data?.groups ?? []}
          restricted={catalogRestricted}
          templates={templates}
          onClose={() => setDialog(null)}
          onSaved={() => { setDialog(null); invalidate(); }}
        />
      )}
      {usageUser && <UserStatisticsDrawer user={usageUser} onClose={() => setUsageUser(null)} />}
      {credUser && <CredDialog user={credUser} onClose={() => setCredUser(null)} />}

      <ConfirmDialog
        open={!!confirmDelete}
        onClose={() => setConfirmDelete(null)}
        onConfirm={executeConfirmDelete}
        title={
          confirmDelete?.type === "single"
            ? `${t("common.delete")} — ${confirmDelete.username}`
            : `Delete ${confirmDelete?.usernames.length ?? 0} selected user(s)?`
        }
        body={
          confirmDelete?.type === "single"
            ? t("users.deleteConfirm")
            : `Are you sure you want to permanently delete ${confirmDelete?.usernames.length ?? 0} selected user(s)? This action cannot be undone.`
        }
        danger
        loading={deleteUser.isPending}
      />

      {bulkDialog && (
        <BulkUserDialog
          open={bulkDialog}
          onClose={() => setBulkDialog(false)}
          catalog={catalogQ.data?.groups ?? []}
          restricted={catalogRestricted}
          templates={templates}
          onSaved={invalidate}
        />
      )}
      {bulkTemplateDialog && (
        <BulkTemplateDialog
          usernames={[...selected]}
          templates={templates}
          onClose={() => setBulkTemplateDialog(false)}
          onDone={() => { setBulkTemplateDialog(false); setSelected(new Set()); invalidate(); }}
        />
      )}
      {bulkInboundDialog && (
        <BulkInboundDialog
          usernames={[...selected]}
          catalog={catalogQ.data?.groups ?? []}
          onClose={() => setBulkInboundDialog(false)}
          onDone={() => { setBulkInboundDialog(false); setSelected(new Set()); invalidate(); }}
        />
      )}
      {transferDialog && (
        <TransferUsersDialog
          usernames={[...selected]}
          onClose={() => setTransferDialog(false)}
          onDone={() => { setTransferDialog(false); setSelected(new Set()); invalidate(); }}
        />
      )}

      {statusDeleteDialog && (
        <DeleteByStatusDialog
          open={statusDeleteDialog}
          onClose={() => setStatusDeleteDialog(false)}
          onDeleted={invalidate}
        />
      )}
    </div>
  );
}

function MenuItem({ icon, label, onClick, danger }: { icon: React.ReactNode; label: string; onClick: () => void; danger?: boolean }) {
  return (
    <button onClick={onClick}
      className={cn("flex w-full items-center gap-2.5 px-3.5 py-2 text-[13px] transition-colors",
        danger ? "text-danger hover:bg-danger-soft" : "text-content-2 hover:bg-surface-2 hover:text-content")}>
      {icon}{label}
    </button>
  );
}

// ---------------------------------------------------------------- dialog ---

function CreateUserButton({ onClick }: { onClick: () => void }) {
  const t = useT();
  const perms = useAdminPerms();
  if (!perms.can("users", "edit")) return null;
  return (
    <Button size="sm" onClick={onClick}>
      <UserPlus size={14} />{t("users.new")}
    </Button>
  );
}

function UserDialog({ mode, user, catalog, restricted, templates, onClose, onSaved }: {
  mode: "create" | "edit"; user?: User;
  catalog: InboundCatalogGroup[];
  restricted?: boolean; templates: UserTemplate[];
  onClose: () => void; onSaved: () => void;
}) {
  const t = useT();
  const [form, setForm] = useState<UserForm>(() => {
    if (mode === "edit" && user) {
      return {
        ...emptyForm,
        username: user.username, note: user.note ?? "", status: user.status,
        dataLimitGB: user.data_limit ? String(user.data_limit / 1024 ** 3) : "",
        ipLimit: user.ip_limit ? String(user.ip_limit) : "",
        deviceLimit: user.device_limit ? String(user.device_limit) : "",
        downloadLimitMbps: String(user.download_limit_mbps ?? 0),
        uploadLimitMbps: String(user.upload_limit_mbps ?? 0),
        expireDate: user.expire ? localDate(user.expire * 1000) : "",
        inbounds: user.proxies
          ? Object.fromEntries(Object.keys(user.proxies).map((p) => [p, user.inbounds?.[p] ?? []]))
          : {},
        coreAccess: structuredClone(user.core_access ?? {}),
        telegramId: user.telegram_id ? String(user.telegram_id) : "",
      };
    }
    return emptyForm;
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const qc = useQueryClient();
  // α7.2 (item 12): username generator state
  const [genLen, setGenLen] = useState(8);
  const [genBusy, setGenBusy] = useState(false);

  const enrolledDevicesQ = useQuery({
    queryKey: ["zagros", "subscription-devices", user?.username],
    queryFn: () => api.get<{ devices: Array<{ id: number; device: string; first_seen: string; last_seen: string; user_agent: string | null }> }>(
      `/zagros/users/by-username/${encodeURIComponent(user!.username)}/devices`,
    ),
    enabled: mode === "edit" && Boolean(user?.username),
  });
  const appOverviewQ = useQuery({
    queryKey: ["zagros", "application-overview", user?.username],
    queryFn: () => api.get<{
      user_id: number; username: string; access_mode: string;
      app_username: string | null;
      has_app_credentials: boolean;
      grants: Array<{ application_id: string; name: string; bound_at: string | null }>;
      latest_builds: Record<string, {
        build_id: string; version: string | null; build_number: number | null;
        status: string; progress: number | null; created_at: string | null;
        file_count: number;
        artifacts: Array<{ platform: string; arch: string; artifact: string;
          filename: string; rel_path: string; sha256: string; size_bytes: number }>;
      } | null>;
    }>(`/zagros/users/by-username/${encodeURIComponent(user!.username)}/application-overview`),
    enabled: mode === "edit" && Boolean(user?.username),
  });
  // f-panel-4: 'default' users follow the panel-wide Subscriptions setting,
  // so the Application-login card renders only when the EFFECTIVE mode is
  // application (explicit override, or default + panel set to app login).
  const globalSettingsQ = useQuery({
    queryKey: ["zagros", "portal"],
    queryFn: () => api.get<{ client_auth_mode?: string }>("/zagros/settings/portal"),
    enabled: mode === "edit",
  });
  const effectiveAppLogin =
    appOverviewQ.data?.access_mode === "application"
    || (appOverviewQ.data?.access_mode === "default"
        && globalSettingsQ.data?.client_auth_mode === "application_login");
  const [issuedCreds, setIssuedCreds] = useState<{ app_username: string; app_password: string } | null>(null);
  const [issueBusy, setIssueBusy] = useState(false);
  const issueAppCreds = async () => {
    const platformId = appOverviewQ.data?.user_id;
    if (!user || platformId == null) return;
    setIssueBusy(true);
    try {
      const res = await api.post<{ username: string; password: string }>(
        `/zagros/users/${platformId}/app-credentials`, {});
      setIssuedCreds({ app_username: res.username, app_password: res.password });
      await appOverviewQ.refetch();
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : t("common.error"));
    } finally {
      setIssueBusy(false);
    }
  };
  const [accessBusy, setAccessBusy] = useState(false);
  const setAccessMode = async (next: string) => {
    const platformId = appOverviewQ.data?.user_id;
    const current = appOverviewQ.data?.access_mode;
    if (!user || platformId == null || next === current) return;
    if (current === "application" && next !== "application"
        && !window.confirm(t("users.accessModeLeaveConfirm"))) return;
    setAccessBusy(true);
    try {
      await api.post(`/zagros/users/${platformId}/access-mode`, { mode: next });
      toast.ok(t("users.accessModeUpdated"));
      await appOverviewQ.refetch();
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : t("common.error"));
    } finally {
      setAccessBusy(false);
    }
  };
  const copyIssued = async (text: string) => {
    if (await copyText(text)) toast.ok("copied");
    else toast.error(t("common.error"));
  };
  const removeEnrolledDevice = async (id?: number) => {
    if (!user) return;
    try {
      await api.delete(`/zagros/users/by-username/${encodeURIComponent(user.username)}/devices${id ? `/${id}` : ""}`);
      toast.ok(t("common.deleted"));
      await enrolledDevicesQ.refetch();
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : t("common.error"));
    }
  };

  const canonicalSubQ = useQuery({
    queryKey: ["zagros", "subscription-url", user?.username],
    queryFn: () => api.get<CanonicalSubscriptionURL>(
      `/zagros/users/by-username/${encodeURIComponent(user!.username)}/subscription-url`,
    ),
    enabled: mode === "edit" && Boolean(user?.username),
  });
  const chosen = Object.keys(form.inbounds);
  const hasCoreAccess = Object.values(form.coreAccess).some((tags) => tags.length > 0);
  const hasAnyAccess = chosen.length > 0 || hasCoreAccess;
  const subUrl = canonicalSubQ.data
    ? (canonicalSubQ.data.url || absolutizeSub(canonicalSubQ.data.path))
    : null;

  // α7.2 (item 11): on CREATE everything is pre-selected once the catalog
  // arrives (without clobbering a template pre-fill or admin edits).
  // f-tplsel-1: a template chosen before the catalog lands must NEVER be
  // "helped" by this prefill — the template owns the selection.
  const prefilled = useRef(false);
  useEffect(() => {
    if (mode !== "create" || prefilled.current || !catalog.length) return;
    prefilled.current = true;
    setForm((f) => {
      if (f.templateId != null) return f;
      const xg = catalog.find((g) => g.core_id === XRAY_CORE_ID);
      return {
        ...f,
        inbounds: Object.keys(f.inbounds).length ? f.inbounds : (xg ? allLegacySelected(xg) : f.inbounds),
        coreAccess: Object.keys(f.coreAccess).length ? f.coreAccess : allCoreAccess(catalog),
      };
    });
  }, [mode, catalog]);

  // α7.2 (item 12): letters+digits at a configurable length, verified unique
  // against the real user API before filling the field.
  const generateUsername = async () => {
    setGenBusy(true);
    try {
      for (let attempt = 0; attempt < 8; attempt++) {
        const name = randomUsername(genLen);
        try {
          await api.get(`/user/${encodeURIComponent(name)}`);
          continue; // taken — regenerate
        } catch (e) {
          if (e instanceof ApiError && e.status === 404) {
            setForm((f) => ({ ...f, username: name }));
            return;
          }
          throw e; // real failure (500, network…) — surface it honestly
        }
      }
      toast.error("could not find a free username — try again");
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : t("common.error"));
    } finally {
      setGenBusy(false);
    }
  };

  // Template pre-fill (mode 1): data limit, expiry, username affixes and
  // the template's inbound sets flow into the form in one click.
  // f-tplsel-1: the template's xray wildcard ({} = "every inbound") is
  // EXPANDED against the live catalog, exactly how the Templates editor
  // displays it — an unexpanded {} rendered as zero checkboxes, which read
  // as "the template selected nothing" and forced manual re-picking.
  const applyTemplate = (id: number | null) => {
    const tp = templates.find((x) => x.id === id);
    if (!tp) return setForm((current) => ({ ...current, templateId: id }));
    const tplInbounds = structuredClone(tp.inbounds ?? {});
    if (!Object.keys(tplInbounds).length) {
      const xg = catalog.find((g) => g.core_id === XRAY_CORE_ID);
      if (xg) Object.assign(tplInbounds, allLegacySelected(xg));
    }
    setForm((current) => {
      const generated = templateUsername(tp);
      return {
        ...current,
        templateId: id,
        // A template is a complete creation source. Honour its username
        // policy when the admin has not already entered an explicit name.
        username: current.username.trim() || generated,
        // f-templdate-1: a template's "no limit"/"no expiry" is NO OPINION —
        // it must not wipe what the admin already typed above it (the dialog
        // lays Expiry above Template, so top-to-bottom filling lost the date).
        // A value the template DOES carry still wins: that is what
        // "from template" means.
        dataLimitGB: tp.data_limit ? String(tp.data_limit / 1024 ** 3) : current.dataLimitGB,
        expireDate: tp.expire_duration
          ? localDate(Date.now() + tp.expire_duration * 1000)
          : current.expireDate,
        inbounds: tplInbounds,
        // Do not merge with the manual "select all" prefill: that silently
        // granted cores the selected template never contained.
        coreAccess: structuredClone(tp.core_access ?? {}),
      };
    });
  };

  const save = async () => {
    setBusy(true); setError("");
    const data_limit = form.dataLimitGB ? Math.round(parseFloat(form.dataLimitGB) * 1024 ** 3) : null;
    const ip_limit = form.ipLimit ? Math.max(0, parseInt(form.ipLimit, 10) || 0) : null;
    const device_limit = form.deviceLimit ? Math.max(0, parseInt(form.deviceLimit, 10) || 0) : null;
    const download_limit_mbps = Math.max(0, Math.trunc(Number(form.downloadLimitMbps) || 0));
    const upload_limit_mbps = Math.max(0, Math.trunc(Number(form.uploadLimitMbps) || 0));
    const expire = form.expireDate ? Math.floor(new Date(form.expireDate + "T23:59:59").getTime() / 1000) : null;
    const proxySettings: Record<string, Record<string, unknown>> = {};
    const inboundSel: Record<string, string[]> = {};
    for (const p of chosen) {
      proxySettings[p] = user?.proxies?.[p] ? { ...(user.proxies[p] as Record<string, unknown>) } : {};
      inboundSel[p] = form.inbounds[p] ?? [];
    }
    try {
      if (mode === "create") {
        await api.post("/user", {
          username: form.username.trim(), status: form.status,
          access_mode: form.accessMode,
          data_limit, ip_limit, device_limit, download_limit_mbps, upload_limit_mbps, expire,
          note: form.note || null,
          proxies: proxySettings,
          inbounds: inboundSel,
          data_limit_reset_strategy: "no_reset",
          telegram_id: form.telegramId ? Number(form.telegramId) : null,
          // always explicit: an empty mapping means "xray only" by the
          // admin's choice — omitting the key would hand the user the
          // panel's API defaults (meant for Marzban-style bots).
          core_access: Object.fromEntries(Object.entries(form.coreAccess).filter(([, tags]) => tags.length)),
          // f-reseller-policy-1: required when the creating admin has
          // enforced templates — the server re-applies the template's
          // quota/expiry/access regardless of the values above.
          template_id: form.templateId ?? null,
        });
        toast.ok(`${form.username} created`);
      } else if (user) {
        const body: Record<string, unknown> = {
          data_limit,
          // The compatibility update model treats null as "field omitted";
          // explicit zero is the API spelling for clearing either limit.
          ip_limit: ip_limit ?? 0, device_limit: device_limit ?? 0,
          download_limit_mbps, upload_limit_mbps,
          // f-expireclear-1: the API treats null as "field omitted" —
          // explicit zero is the spelling for clearing the expiry.
          expire: expire ?? 0, note: form.note || null,
          telegram_id: form.telegramId ? Number(form.telegramId) : null,
        };
        // Send status only when the admin actually changed it: an expired
        // user's dialog echoes status='expired' back, and a future expire
        // date alone must reactivate the user server-side (f-panel-9).
        if (form.status !== user.status) body.status = form.status;
        // f-xrayclear-1: an explicit EMPTY mapping now removes every Xray
        // protocol server-side (omitted = no change). The old guard skipped
        // the key when the admin unchecked the last protocol, so the removal
        // silently never happened. Send it whenever the user had xray config.
        if (chosen.length || (user.proxies && Object.keys(user.proxies).length)) {
          body.proxies = proxySettings; body.inbounds = inboundSel;
        }
        if (Object.keys(form.coreAccess).length || Object.keys(user.core_access ?? {}).length) {
          body.core_access = form.coreAccess;
        }
        await api.put(`/user/${user.username}`, body);
        toast.ok(t("common.saved"));
      }
      qc.invalidateQueries({ queryKey: ["users"] });
      onSaved();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : t("common.error"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open onClose={onClose}
      title={mode === "create" ? t("users.new") : `${t("common.edit")} — ${user?.username}`}
      wide
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
          <Button onClick={save} loading={busy}
            disabled={
              (mode === "create" && (!usernameValid(form.username.trim()) ||
                (form.mode === "template" && form.templateId == null))) ||
              !hasAnyAccess
            }>
            {t("common.save")}
          </Button>
        </>
      }
    >
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="username" required
          hint={mode === "create"
            ? (form.username && !usernameValid(form.username)
                ? "3–32 chars; use letters, digits, _, -, @ or ."
                : "letters + digits — or generate a random one")
            : undefined}>
          <div className={mode === "create"
            ? "grid grid-cols-[minmax(0,1fr)_4rem_auto] items-center gap-2"
            : ""}>
            <Input id="username" value={form.username} disabled={mode === "edit"} autoComplete="off"
              invalid={mode === "create" && !!form.username && !usernameValid(form.username)}
              /* grid tracks, not flex: the <input>'s intrinsic width made the
                 flex row overflow INTO the status select (clicks on generate
                 landed on the select — caught by the browser gate) */
              onChange={(e) => setForm({ ...form, username: e.target.value })} />
            {mode === "create" && (
              <>
                <Input type="number" min={4} max={32} value={genLen} aria-label={t("username length")}
                  title={t("generated username length (4–32)")}
                  className="w-16"
                  onChange={(e) => setGenLen(Math.max(4, Math.min(32, parseInt(e.target.value, 10) || 8)))} />
                <Button type="button" variant="secondary" size="sm" onClick={generateUsername}
                  loading={genBusy} title={t("generate a unique random username")}>
                  <Dices size={14} /> generate
                </Button>
              </>
            )}
          </div>
        </Field>
        <Field label={t("common.status")}>
          <Select value={form.status} onChange={(e) => setForm({ ...form, status: e.target.value as UserStatus })}>
            {ALL_STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
          </Select>
        </Field>
        <Field label={`${t("users.limit")} (GB)`} hint={t("empty = unlimited")}>
          <Input id="dataLimit" type="number" min="0" step="0.1" value={form.dataLimitGB}
            onChange={(e) => setForm({ ...form, dataLimitGB: e.target.value })} />
        </Field>
        <Field label={t("users.ipLimit")} hint={t("users.ipLimitHint")}>
          <Input id="ipLimit" type="number" min="0" step="1" value={form.ipLimit}
            onChange={(e) => setForm({ ...form, ipLimit: e.target.value })} />
        </Field>
        <Field label={t("users.deviceLimit")} hint={t("users.deviceLimitHint")}>
          <Input id="deviceLimit" type="number" min="0" step="1" value={form.deviceLimit}
            onChange={(e) => setForm({ ...form, deviceLimit: e.target.value })} />
        </Field>
        {mode === "edit" && (
          <div className="sm:col-span-2 rounded-xl border border-border bg-surface-2 p-3">
            <div className="mb-2 flex items-center justify-between gap-2">
              <div>
                <p className="text-xs font-medium">{t("users.enrolledDevices")}</p>
                <p className="text-[11px] text-content-3">{t("users.enrolledDevicesHint")}</p>
              </div>
              {(enrolledDevicesQ.data?.devices.length ?? 0) > 0 && (
                <Button type="button" size="sm" variant="ghost" onClick={() => void removeEnrolledDevice()}>
                  <Trash2 size={13} />{t("users.clearDevices")}
                </Button>
              )}
            </div>
            <div className="space-y-1.5">
              {(enrolledDevicesQ.data?.devices ?? []).map((device) => (
                <div key={device.id} className="flex items-center justify-between gap-2 rounded-lg border border-line/60 px-2.5 py-2">
                  <div className="min-w-0">
                    <code className="text-[11px]" dir="ltr">{device.device}</code>
                    <p className="truncate text-[11px] text-content-3">last seen {formatDate(device.last_seen)}</p>
                  </div>
                  <Button type="button" size="sm" variant="ghost" aria-label="remove device"
                    onClick={() => void removeEnrolledDevice(device.id)}><Trash2 size={13} /></Button>
                </div>
              ))}
              {!enrolledDevicesQ.isLoading && (enrolledDevicesQ.data?.devices.length ?? 0) === 0 && (
                <p className="py-2 text-center text-[11px] text-content-3">{t("users.noEnrolledDevices")}</p>
              )}
            </div>
          </div>
        )}
        {mode === "create" && (
          <div className="sm:col-span-2 rounded-xl border border-border bg-surface-2 p-3">
            <div className="flex items-center justify-between gap-2 rounded-lg border border-line/60 px-2.5 py-2">
              <div className="min-w-0">
                <p className="text-[11px] font-medium">{t("users.accessMode")}</p>
                <p className="text-[11px] text-content-3">{t("users.accessModeCreateHint")}</p>
              </div>
              <Select value={form.accessMode}
                onChange={(e) => setForm((prev) => ({ ...prev, accessMode: e.target.value }))}>
                <option value="default">{t("users.accessModeDefault")}</option>
                <option value="subscription">{t("users.accessModeSubscription")}</option>
                <option value="application">{t("users.accessModeApplication")}</option>
              </Select>
            </div>
          </div>
        )}
        {mode === "edit" && (
          <div className="sm:col-span-2 rounded-xl border border-border bg-surface-2 p-3">
            <div className="mb-2 flex items-center justify-between gap-2 rounded-lg border border-line/60 px-2.5 py-2">
              <div className="min-w-0">
                <p className="text-[11px] font-medium">{t("users.accessMode")}</p>
                <p className="text-[11px] text-content-3">{t("users.accessModeHint")}</p>
              </div>
              <Select value={appOverviewQ.data?.access_mode ?? "default"}
                disabled={accessBusy || appOverviewQ.data?.user_id == null}
                onChange={(e) => void setAccessMode(e.target.value)}>
                <option value="default">{t("users.accessModeDefault")}</option>
                <option value="subscription">{t("users.accessModeSubscription")}</option>
                <option value="application">{t("users.accessModeApplication")}</option>
              </Select>
            </div>
            {effectiveAppLogin && (
            <>
            <div className="mb-2 flex items-center justify-between gap-2">
              <div>
                <p className="text-xs font-medium">{t("users.appLogin")}</p>
                <p className="text-[11px] text-content-3">{t("users.appLoginHint")}</p>
              </div>
              <Button type="button" size="sm" variant="secondary" onClick={() => void issueAppCreds()}
                loading={issueBusy} disabled={appOverviewQ.data?.user_id == null}>
                {appOverviewQ.data?.has_app_credentials ? t("users.reissueAppCreds") : t("users.issueAppCreds")}
              </Button>
            </div>
            {issuedCreds && (
              <div className="mb-2 space-y-1.5 rounded-lg border border-border p-2.5">
                <p className="text-[11px] font-medium">{t("users.appCredsIssued")}</p>
                {([["users.appUsername", issuedCreds.app_username],
                    ["users.appPassword", issuedCreds.app_password]] as const).map(([key, value]) => (
                  <div key={key} className="flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <p className="text-[11px] text-content-3">{t(key)}</p>
                      <code className="break-all text-[11px]" dir="ltr">{value}</code>
                    </div>
                    <Button type="button" size="sm" variant="ghost" onClick={() => void copyIssued(value)}>
                      <Copy size={13} />
                    </Button>
                  </div>
                ))}
                <div className="flex justify-end">
                  <Button type="button" size="sm" variant="ghost" onClick={() => setIssuedCreds(null)}>
                    {t("common.cancel")}
                  </Button>
                </div>
              </div>
            )}
            {appOverviewQ.data && (
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2 rounded-lg border border-line/60 px-2.5 py-2">
                  <div className="min-w-0">
                    <p className="text-[11px] text-content-3">{t("users.appUsername")}</p>
                    {appOverviewQ.data.app_username ? (
                      <code className="text-[11px]" dir="ltr">{appOverviewQ.data.app_username}</code>
                    ) : (
                      <p className="text-[11px]">{t("users.appNoCreds")}</p>
                    )}
                  </div>
                  {appOverviewQ.data.app_username && (
                    <Button type="button" size="sm" variant="ghost" aria-label="copy username"
                      onClick={() => void copyIssued(appOverviewQ.data!.app_username!)}>
                      <Copy size={13} />
                    </Button>
                  )}
                </div>
                <div className="rounded-lg border border-line/60 px-2.5 py-2">
                  <p className="text-[11px] text-content-3">{t("users.appBoundTo")}</p>
                  {appOverviewQ.data.grants.length === 0 ? (
                    <p className="text-[11px]">{t("users.appNoGrants")}</p>
                  ) : (
                    <div className="mt-1 space-y-1">
                      {appOverviewQ.data.grants.map((g) => {
                        const build = appOverviewQ.data!.latest_builds[g.application_id];
                        return (
                          <div key={g.application_id} className="flex items-center justify-between gap-2">
                            <span className="truncate text-[11px] font-medium">{g.name}</span>
                            <span className="shrink-0 text-[11px] text-content-3">
                              {build
                                ? `${t("users.appLatestBuild")}: ${build.version ?? build.build_id} (${build.file_count})`
                                : t("users.appNoBuild")}
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>
            )}
            </>
            )}
          </div>
        )}
        <Field label={t("Download Limit (Mbps)")} hint={t("0 = Unlimited · aggregate across all cores")}>
          <Input id="downloadLimitMbps" type="number" min="0" max="100000" step="1"
            value={form.downloadLimitMbps}
            onChange={(e) => setForm({ ...form, downloadLimitMbps: e.target.value })} />
        </Field>
        <Field label={t("Upload Limit (Mbps)")} hint={t("0 = Unlimited · aggregate across all cores")}>
          <Input id="uploadLimitMbps" type="number" min="0" max="100000" step="1"
            value={form.uploadLimitMbps}
            onChange={(e) => setForm({ ...form, uploadLimitMbps: e.target.value })} />
        </Field>
        <Field label={t("users.expire")} hint={t("empty = never (clearing the date removes the expiry)")}>
          <div className="flex items-center gap-1.5">
            <Input type="date" value={form.expireDate}
              onChange={(e) => setForm({ ...form, expireDate: e.target.value })} />
            {form.expireDate && (
              <Button variant="ghost" size="icon" type="button" aria-label={t("clear expiry")}
                onClick={() => setForm({ ...form, expireDate: "" })}>
                <X size={14} />
              </Button>
            )}
          </div>
        </Field>

        {mode === "create" && (
          <div className="sm:col-span-2">
            <Field label={t("users.template")}>
              <div className="grid grid-cols-2 gap-2">
                {(["template", "manual"] as const).map((m) => (
                  <button key={m} type="button"
                    onClick={() => setForm({ ...form, mode: m, templateId: m === "manual" ? null : form.templateId })}
                    className={cn("rounded-xl border px-3 py-2.5 text-start transition-colors",
                      form.mode === m ? "border-brand bg-brand-soft" : "border-border hover:border-border-strong")}>
                    <span className="block text-[13px] font-medium">
                      {m === "template" ? t("users.mode.template") : t("users.mode.manual")}
                    </span>
                    <span className="mt-1 block text-[11px] text-content-3">
                      {m === "template"
                        ? "pre-filled limits + inbound sets"
                        : t("users.mode.manualHint")}
                    </span>
                  </button>
                ))}
              </div>
            </Field>
          </div>
        )}

        {mode === "create" && form.mode === "template" && (
          <div className="sm:col-span-2">
            <Field label={t("users.template")} required hint={templates.length === 0 ? "no templates yet — create one in Templates" : undefined}>
              <Select value={form.templateId ?? ""} onChange={(e) => applyTemplate(e.target.value ? Number(e.target.value) : null)}>
                <option value="">— choose a template —</option>
                {templates.map((tp) => (
                  <option key={tp.id} value={tp.id}>
                    {tp.name} · {tp.data_limit ? `${(tp.data_limit / 1024 ** 3).toFixed(0)}GB` : "∞"} · {tp.expire_duration ? `${Math.round(tp.expire_duration / 86400)}d` : "no expiry"}
                  </option>
                ))}
              </Select>
            </Field>
          </div>
        )}

        <div className="sm:col-span-2">
          <Field label={t("users.protocols")}
            hint={!hasAnyAccess
              ? "select at least one inbound on any core"
              : `${chosen.length} xray protocol${chosen.length === 1 ? "" : "s"} · ${Object.values(form.coreAccess).filter((tags) => tags.length).length} additional core${Object.values(form.coreAccess).filter((tags) => tags.length).length === 1 ? "" : "s"}`}>
            <CoreAccessPicker
            restricted={restricted}
              groups={catalog}
              value={form.coreAccess}
              onChange={(next) => setForm({ ...form, coreAccess: next })}
              xrayValue={form.inbounds}
              onXrayChange={(next) => setForm({ ...form, inbounds: next })}
            />
          </Field>
        </div>

        <Field label={t("users.telegramId")}>
          <Input type="number" value={form.telegramId} onChange={(e) => setForm({ ...form, telegramId: e.target.value })} />
        </Field>
        <div className="sm:col-span-2">
          <Field label={t("users.note")}>
            <Input value={form.note} onChange={(e) => setForm({ ...form, note: e.target.value })} />
          </Field>
        </div>

        {mode === "edit" && subUrl && (
          <div className="sm:col-span-2 rounded-xl border border-border bg-surface-2 p-3">
            <p className="mb-1.5 text-[11px] font-medium text-content-3">{t("users.qr")} — every core, one link</p>
            <div className="flex items-start gap-2.5">
              <QRCodeSVG value={subUrl} size={104} level="M"
                bgColor="transparent" fgColor="currentColor"
                aria-label={t("users.qr")} />
              <div className="min-w-0 flex-1">
                <code className="mb-1.5 block truncate font-mono text-[11px] text-content-2" dir="ltr">{subUrl}</code>
                <Button variant="secondary" size="sm" onClick={async () => (await copyText(subUrl)) ? toast.ok(t("common.copied")) : toast.error(t("common.error"))}>
                  <Copy size={13} /> {t("common.copy")}
                </Button>
              </div>
            </div>
          </div>
        )}

      </div>
      {error && <p role="alert" className="mt-3 rounded-xl border border-danger/30 bg-danger-soft px-3 py-2 text-xs text-danger">{error}</p>}
    </Dialog>
  );
}

// ------------------------------------------------------------------------ //
// f-templink-1: bulk template apply + bulk single-inbound grant/revoke.
// ------------------------------------------------------------------------ //

function BulkTemplateDialog({ usernames, templates, onClose, onDone }: {
  usernames: string[];
  templates: UserTemplate[];
  onClose: () => void;
  onDone: () => void;
}) {
  const t = useT();
  const digits = useDigits();
  const [templateId, setTemplateId] = useState<string>("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const run = async () => {
    if (!templateId) return;
    setBusy(true); setError("");
    try {
      const res = await api.post<{ applied: string[]; errors: Array<{ username: string; error: string }> }>(
        "/zagros/users/apply-template",
        { template_id: Number(templateId), usernames });
      if (res.errors.length) {
        toast.info(`${res.applied.length} applied, ${res.errors.length} failed — first: ${res.errors[0].username}: ${res.errors[0].error}`);
      } else {
        toast.ok(`${res.applied.length} ${t("users.templateApplied")}`);
      }
      onDone();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : t("common.error"));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog open onClose={onClose} title={t("users.applyTemplateTitle")}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
          <Button onClick={run} loading={busy} disabled={!templateId}>{t("common.apply")}</Button>
        </>
      }>
      <p className="mb-3 text-[12px] leading-5 text-content-3">{t("users.applyTemplateHint")}</p>
      <Field label={t("users.template")}>
        <Select value={templateId} onChange={(e) => setTemplateId(e.target.value)}>
          <option value="">{t("users.templatePick")}</option>
          {templates.map((tp) => <option key={tp.id} value={String(tp.id)}>{tp.name}</option>)}
        </Select>
      </Field>
      <p className="mt-2 text-[11.5px] text-content-3">{digits(String(usernames.length))} {t("users.bulkSelected")}</p>
      {error && <p className="mt-2 text-[12px] text-danger">{error}</p>}
    </Dialog>
  );
}

function BulkInboundDialog({ usernames, catalog, onClose, onDone }: {
  usernames: string[];
  catalog: InboundCatalogGroup[];
  onClose: () => void;
  onDone: () => void;
}) {
  const t = useT();
  const digits = useDigits();
  const [coreId, setCoreId] = useState<string>("");
  const [tag, setTag] = useState<string>("");
  const [mode, setMode] = useState<"add" | "remove">("add");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const cores = catalog.filter((g) => g.core_id !== XRAY_CORE_ID && g.inbounds.length);
  const tagsOf = (cid: string) => cores.find((g) => g.core_id === cid)?.inbounds ?? [];
  const run = async () => {
    if (!coreId || !tag) return;
    setBusy(true); setError("");
    try {
      const res = await api.post<{ changed: string[]; errors: Array<{ username: string; error: string }> }>(
        "/zagros/users/bulk-inbound",
        { action: mode, core_id: coreId, tag, usernames });
      if (res.errors.length) {
        toast.info(`${res.changed.length} changed, ${res.errors.length} failed — first: ${res.errors[0].username}: ${res.errors[0].error}`);
      } else {
        toast.ok(`${res.changed.length} ${t("users.inboundChanged")}`);
      }
      onDone();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : t("common.error"));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog open onClose={onClose} title={t("users.bulkInboundTitle")}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
          <Button onClick={run} loading={busy} disabled={!coreId || !tag}>{t("common.apply")}</Button>
        </>
      }>
      <p className="mb-3 text-[12px] leading-5 text-content-3">{t("users.bulkInboundHint")}</p>
      <div className="grid gap-3 sm:grid-cols-3">
        <Field label={t("users.action")}>
          <Select value={mode} onChange={(e) => setMode(e.target.value as "add" | "remove")}>
            <option value="add">{t("users.grant")}</option>
            <option value="remove">{t("users.revoke")}</option>
          </Select>
        </Field>
        <Field label={t("users.core")}>
          <Select value={coreId} onChange={(e) => { setCoreId(e.target.value); setTag(""); }}>
            <option value="">{t("users.corePick")}</option>
            {cores.map((g) => <option key={g.core_id} value={g.core_id}>{g.name}</option>)}
          </Select>
        </Field>
        <Field label={t("users.inbound")}>
          <Select value={tag} onChange={(e) => setTag(e.target.value)} disabled={!coreId}>
            <option value="">{t("users.inboundPick")}</option>
            {tagsOf(coreId).map((i) => <option key={i.tag} value={i.tag}>{i.tag}</option>)}
          </Select>
        </Field>
      </div>
      <p className="mt-2 text-[11.5px] text-content-3">{digits(String(usernames.length))} {t("users.bulkSelected")}</p>
      {error && <p className="mt-2 text-[12px] text-danger">{error}</p>}
    </Dialog>
  );
}

function BulkUserDialog({
  open,
  onClose,
  catalog,
  restricted,
  templates,
  onSaved,
}: {
  open: boolean;
  onClose: () => void;
  catalog: InboundCatalogGroup[];
  restricted?: boolean;
  templates: UserTemplate[];
  onSaved: () => void;
}) {
  const t = useT();
  const [count, setCount] = useState("5");
  const [prefix, setPrefix] = useState("user");
  const [status, setStatus] = useState<UserStatus>("active");
  const [templateId, setTemplateId] = useState<number | null>(null);
  const [dataLimitGB, setDataLimitGB] = useState("");
  const [expireDays, setExpireDays] = useState("");
  const [downloadMbps, setDownloadMbps] = useState("");
  const [uploadMbps, setUploadMbps] = useState("");
  const [coreAccess, setCoreAccess] = useState<Record<string, string[]>>({});
  const [xrayInbounds, setXrayInbounds] = useState<Record<string, string[]>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const applyTemplate = (id: number | null) => {
    setTemplateId(id);
    if (!id) return;
    const tp = templates.find((t) => t.id === id);
    if (tp) {
      if (tp.data_limit) setDataLimitGB(String(tp.data_limit / 1024 ** 3));
      if (tp.expire_duration) setExpireDays(String(Math.round(tp.expire_duration / 86400)));
    }
  };

  const createBulk = async () => {
    setBusy(true);
    setError("");
    const cnt = Math.max(1, Math.min(100, parseInt(count, 10) || 1));
    const data_limit_gb = parseFloat(dataLimitGB) || undefined;
    const expire_days = parseInt(expireDays, 10) || undefined;
    const download_limit_mbps = parseInt(downloadMbps, 10) || undefined;
    const upload_limit_mbps = parseInt(uploadMbps, 10) || undefined;

    try {
      const res = await api.post<{ ok: boolean; created_count: number; usernames: string[] }>(
        "/zagros/users/bulk-create",
        {
          count: cnt,
          prefix: prefix.trim() || "user",
          status,
          data_limit_gb,
          expire_days,
          download_limit_mbps,
          upload_limit_mbps,
          template_id: templateId,
          core_access: Object.fromEntries(Object.entries(coreAccess).filter(([, tags]) => tags.length)),
        }
      );
      toast.ok(`Created ${res.created_count} users successfully`);
      onSaved();
      onClose();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : t("common.error"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title={t("Create Bulk Users")}
      wide
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
          <Button onClick={createBulk} loading={busy}>{t("Create Users")}</Button>
        </>
      }
    >
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label={t("Count (1–100)")} required>
          <Input type="number" min={1} max={100} value={count} onChange={(e) => setCount(e.target.value)} />
        </Field>
        <Field label={t("Username Prefix")} required hint={t("e.g. user -> user_a1b2")}>
          <Input value={prefix} onChange={(e) => setPrefix(e.target.value)} />
        </Field>
        {templates.length > 0 && (
          <div className="sm:col-span-2">
            <Field label={t("Use Template (Optional)")}>
              <Select value={templateId ?? ""} onChange={(e) => applyTemplate(e.target.value ? Number(e.target.value) : null)}>
                <option value="">— none —</option>
                {templates.map((tp) => (
                  <option key={tp.id} value={tp.id}>
                    {tp.name} · {tp.data_limit ? `${(tp.data_limit / 1024 ** 3).toFixed(0)}GB` : "∞"}
                  </option>
                ))}
              </Select>
            </Field>
          </div>
        )}
        <Field label={t("Data Limit (GB)")} hint={t("0 = unlimited")}>
          <Input type="number" step="0.1" value={dataLimitGB} onChange={(e) => setDataLimitGB(e.target.value)} />
        </Field>
        <Field label={t("Expiration (Days)")} hint={t("empty = no expiration")}>
          <Input type="number" value={expireDays} onChange={(e) => setExpireDays(e.target.value)} />
        </Field>
        <Field label={t("Download Limit (Mbps)")} hint={t("0 = unlimited")}>
          <Input type="number" value={downloadMbps} onChange={(e) => setDownloadMbps(e.target.value)} />
        </Field>
        <Field label={t("Upload Limit (Mbps)")} hint={t("0 = unlimited")}>
          <Input type="number" value={uploadMbps} onChange={(e) => setUploadMbps(e.target.value)} />
        </Field>
        <div className="sm:col-span-2">
          <Field label={t("Core Access & Inbounds")}>
            <CoreAccessPicker
            restricted={restricted}
              groups={catalog}
              value={coreAccess}
              onChange={setCoreAccess}
              xrayValue={xrayInbounds}
              onXrayChange={setXrayInbounds}
            />
          </Field>
        </div>
      </div>
      {error && <p role="alert" className="mt-3 rounded-xl border border-danger/30 bg-danger-soft px-3 py-2 text-xs text-danger">{error}</p>}
    </Dialog>
  );
}

function DeleteByStatusDialog({
  open,
  onClose,
  onDeleted,
}: {
  open: boolean;
  onClose: () => void;
  onDeleted: () => void;
}) {
  const t = useT();
  const digits = useDigits();
  const [selectedStatus, setSelectedStatus] = useState("expired");
  const [matchingCount, setMatchingCount] = useState<number | null>(null);
  const [loadingPreview, setLoadingPreview] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [error, setError] = useState("");
  const previewSequence = useRef(0);

  const checkPreview = async (st: string) => {
    const sequence = ++previewSequence.current;
    setLoadingPreview(true);
    setMatchingCount(null);
    setError("");
    try {
      const res = await api.post<{ ok: boolean; matching_count: number }>(
        "/zagros/users/delete-by-status",
        { status: st, confirm: false }
      );
      if (sequence === previewSequence.current) setMatchingCount(res.matching_count);
    } catch (e) {
      if (sequence === previewSequence.current) {
        setMatchingCount(null);
        setError(e instanceof ApiError ? e.message : t("common.error"));
      }
    } finally {
      if (sequence === previewSequence.current) setLoadingPreview(false);
    }
  };

  useEffect(() => {
    if (open) {
      void checkPreview(selectedStatus);
    } else {
      previewSequence.current += 1;
      setMatchingCount(null);
      setLoadingPreview(false);
    }
  }, [open, selectedStatus]);

  const executeDelete = async () => {
    const statusAtDelete = selectedStatus;
    setDeleting(true);
    setError("");
    try {
      const res = await api.post<{
        ok: boolean; deleted_count: number;
        errors?: { username: string; error: string }[];
      }>(
        "/zagros/users/delete-by-status",
        { status: statusAtDelete, confirm: true }
      );
      if (!res.ok) {
        const detail = (res.errors ?? [])
          .map((item) => `${item.username}: ${item.error}`).join("; ")
          || "some users could not be deleted";
        setError(`Deleted ${res.deleted_count} user(s); ${detail}`);
        setMatchingCount(null);
        onDeleted();
        return;
      }
      toast.ok(`Deleted ${res.deleted_count} user(s) with status "${statusAtDelete}"`);
      onDeleted();
      onClose();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : t("common.error"));
    } finally {
      setDeleting(false);
    }
  };

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title={t("Delete Users by Status")}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
          <Button
            variant="danger"
            onClick={executeDelete}
            loading={deleting}
            disabled={deleting || loadingPreview || !!error || matchingCount === null || matchingCount === 0}
          >
            <Trash2 size={14} /> Delete {matchingCount !== null ? digits(String(matchingCount)) : "0"} {selectedStatus} User(s)
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <Field label={t("Select Status")}>
          <Select value={selectedStatus} disabled={deleting || loadingPreview}
            onChange={(e) => setSelectedStatus(e.target.value)}>
            {ALL_STATUSES.map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </Select>
        </Field>

        <Card className="p-4 bg-surface-2 border-border">
          {loadingPreview ? (
            <p className="text-xs text-content-3">{t("Checking matching users…")}</p>
          ) : matchingCount !== null ? (
            matchingCount > 0 ? (
              <p className="text-sm font-medium text-danger">
                Found <span className="font-bold">{digits(String(matchingCount))}</span> user(s) with status "<b>{selectedStatus}</b>".
                Deleting them is permanent and will revoke all access.
              </p>
            ) : (
              <p className="text-sm text-content-3">
                No users found with status "<b>{selectedStatus}</b>".
              </p>
            )
          ) : null}
        </Card>
      </div>
      {error && <p role="alert" className="mt-3 rounded-xl border border-danger/30 bg-danger-soft px-3 py-2 text-xs text-danger">{error}</p>}
    </Dialog>
  );
}


// --------------------------------------------------------------------------- //
// f-panel-keys-1: view + revoke per-inbound auth credentials.
function credentialOf(proxyType: string, settings: Record<string, unknown>): string {
  if (proxyType === "vmess" || proxyType === "vless") return String(settings.id ?? "");
  if (proxyType === "trojan" || proxyType === "shadowsocks") return String(settings.password ?? "");
  return String(settings.password ?? settings.id ?? "");
}

function CredDialog({ user, onClose }: { user: User; onClose: () => void }) {
  const t = useT();
  const td = useTDynamic();
  const qc = useQueryClient();
  const [revealed, setRevealed] = useState<Record<string, boolean>>({});
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [adTagFor, setAdTagFor] = useState<string | null>(null);
  const [adTagValue, setAdTagValue] = useState("");

  // f-panel-keys-1: per-core accounts (vpn cores: ssh/mtproto/...) with
  // their secret material — view, rotate, and (mtproto) per-user ad tag.
  const coreAccounts = useQuery({
    queryKey: ["zagros", "core-credentials", user.username],
    queryFn: () => api.get<{ accounts: CoreAccountCred[] }>(
      `/zagros/user/${encodeURIComponent(user.username)}/core-credentials`),
  });

  const rotateCore = async (acc: CoreAccountCred) => {
    setBusy(`core:${acc.account_id}`); setError("");
    try {
      await api.post(`/zagros/user/${encodeURIComponent(user.username)}/core-credentials/rotate`,
        { core_id: acc.core_id, account_id: acc.account_id });
      toast.ok("credential rotated");
      qc.invalidateQueries({ queryKey: ["zagros", "core-credentials", user.username] });
    } catch (e) {
      setError(e instanceof ApiError ? e.message : t("common.error"));
    } finally { setBusy(""); }
  };

  const setAdTag = async (acc: CoreAccountCred) => {
    setBusy(`tag:${acc.account_id}`); setError("");
    try {
      await api.post(`/zagros/user/${encodeURIComponent(user.username)}/core-credentials/ad-tag`,
        { core_id: acc.core_id, account_id: acc.account_id, ad_tag: adTagValue.trim() });
      toast.ok(adTagValue.trim() ? "ad tag set" : "ad tag cleared");
      setAdTagFor(null);
      qc.invalidateQueries({ queryKey: ["zagros", "core-credentials", user.username] });
    } catch (e) {
      setError(e instanceof ApiError ? e.message : t("common.error"));
    } finally { setBusy(""); }
  };

  return (
    <Dialog open onClose={onClose}
      title={`${t("auth keys")} — ${user.username}`}
      subtitle={t("One key per assigned inbound. Revoke issues a fresh credential; the old one stops working immediately and every core is updated.")}
      footer={<Button variant="ghost" onClick={onClose}>{t("common.close")}</Button>}>
      {coreAccounts.isLoading ? (
        <p className="rounded-xl border border-border px-3 py-4 text-center text-xs text-content-3">…</p>
      ) : !(coreAccounts.data?.accounts?.length) ? (
        <p className="rounded-xl border border-border px-3 py-4 text-center text-xs text-content-3">{t("no assigned inbound")}</p>
      ) : (
        <div className="space-y-2">
          <p className="text-[11px] font-semibold text-content-3">{t("core accounts")}</p>
              {coreAccounts.data.accounts.map((acc) => {
                const key = `${acc.core_id}/${acc.account_id}`;
                const secret = String(acc.credentials.secret ?? acc.credentials.password
                  ?? acc.credentials.uuid ?? acc.credentials.private_key ?? "");
                const shown = revealed[key];
                const tag = String(acc.credentials.ad_tag ?? "");
                return (
                  <div key={key} className="rounded-xl border border-border p-3">
                    <div className="flex items-center gap-2">
                      <Badge tone="info">{acc.core_id}</Badge>
                      <span className="text-[11px] text-content-3" dir="ltr">{acc.protocol}</span>
                      <div className="ms-auto flex items-center gap-1">
                        <Button variant="ghost" size="sm" onClick={() => setRevealed((r) => ({ ...r, [key]: !r[key] }))}>
                          {shown ? t("hide") : t("show")}
                        </Button>
                        <Button variant="ghost" size="sm" onClick={async () => { await copyText(secret); toast.ok("copied"); }}>
                          <Copy size={12} />{t("common.copy")}
                        </Button>
                        {acc.core_id === "mtproto" && !isWebProtocol(acc.protocol) && (
                          <Button variant="ghost" size="sm" loading={busy === `tag:${acc.account_id}`}
                            onClick={() => { setAdTagFor(key); setAdTagValue(tag); }}>
                            {t("ad tag")}
                          </Button>
                        )}
                        <Button variant="secondary" size="sm" loading={busy === `core:${acc.account_id}`}
                          onClick={() => rotateCore(acc)}>
                          <RefreshCcw size={12} />{t("revoke")}
                        </Button>
                      </div>
                    </div>
                    <p className="mt-2 break-all rounded-lg bg-surface-3 px-2.5 py-1.5 font-mono text-[11px] text-content-2" dir="ltr">
                      {shown ? secret : "•".repeat(Math.min(28, Math.max(secret.length, 8)))}
                    </p>
                    {tag && !isWebProtocol(acc.protocol) && (
                      <p className="mt-1 font-mono text-[11px] text-content-3" dir="ltr">ad_tag: {tag}</p>
                    )}
                    {isWebProtocol(acc.protocol) && (
                      <div className="mt-2 space-y-1 text-[11px]">
                        {typeof acc.credentials.hostname === "string" && acc.credentials.hostname && (
                          <p className="break-all font-mono text-content-2" dir="ltr">
                            hostname: {acc.credentials.hostname}
                          </p>
                        )}
                        {typeof acc.credentials.tg_url === "string" && acc.credentials.tg_url && (
                          <a className="inline-flex items-center gap-1 text-brand hover:underline" href={acc.credentials.tg_url}>
                            <ExternalLink size={12} />Open in Telegram
                          </a>
                        )}
                        <p className="text-content-3">Telegram WEB uses the dd secret and hostname; no TCP port or ss:// link.</p>
      </div>
    )}
    {!isWebProtocol(acc.protocol) && typeof acc.credentials.tg_url === "string"
      && acc.credentials.tg_url && (
      <a className="mt-2 inline-flex items-center gap-1 text-brand hover:underline" href={acc.credentials.tg_url}>
        <ExternalLink size={12} />Open in Telegram
      </a>
    )}
    {adTagFor === key && !isWebProtocol(acc.protocol) && (
                      <div className="mt-2 flex items-center gap-1.5">
                        <Input dir="ltr" value={adTagValue} placeholder="32-hex promoted-channel tag (empty = clear)"
                          onChange={(e) => setAdTagValue(e.target.value)} />
                        <Button size="sm" loading={busy === `tag:${acc.account_id}`} onClick={() => setAdTag(acc)}>
                          {t("common.save")}
                        </Button>
                      </div>
                    )}
                  </div>
                );
              })}
          {error && <p role="alert" className="rounded-xl bg-danger-soft px-3 py-2 text-xs text-danger">{error}</p>}
        </div>
      )}
    </Dialog>
  );
}

// ------------------------------------------------------------------------ //
// f-transfer-1: move selected users to another admin — sudo-only.
// Ownership only: credentials, limits, grants and subscription links stay
// with the user; both engines (legacy + platform) are re-pointed server-side.
// ------------------------------------------------------------------------ //

function TransferUsersDialog({ usernames, onClose, onDone }: {
  usernames: string[];
  onClose: () => void;
  onDone: () => void;
}) {
  const t = useT();
  const digits = useDigits();
  const [target, setTarget] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const adminsQ = useQuery({
    queryKey: ["admins"],
    queryFn: () => api.get<AdminUser[]>("/admins"),
  });
  const run = async () => {
    if (!target) return;
    setBusy(true); setError("");
    try {
      const res = await api.post<{ transferred: Array<{ username: string; from: string }>; errors: Array<{ username: string; error: string }> }>(
        "/zagros/users/transfer",
        { usernames, target_admin: target });
      if (res.errors.length) {
        toast.info(`${res.transferred.length} ${t("users.transferred")} · ${res.errors.length} ${t("templates.syncFailed")} — ${res.errors[0].username}: ${res.errors[0].error}`);
      } else {
        toast.ok(`${res.transferred.length} ${t("users.transferred")} → ${target}`);
      }
      onDone();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : t("common.error"));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog open onClose={onClose} title={t("users.transferTitle")}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
          <Button onClick={run} loading={busy} disabled={!target}>{t("users.transferCta")}</Button>
        </>
      }>
      <p className="mb-3 text-[12px] leading-5 text-content-3">{t("users.transferHint")}</p>
      <Field label={t("users.transferTarget")} required>
        <Select value={target} onChange={(e) => setTarget(e.target.value)}>
          <option value="">{t("users.transferPick")}</option>
          {(adminsQ.data ?? []).map((a) => (
            <option key={a.username} value={a.username}>
              {a.username}{a.is_sudo ? " · sudo" : ""}
            </option>
          ))}
        </Select>
      </Field>
      <p className="mt-2 text-[11.5px] text-content-3">{digits(String(usernames.length))} {t("users.bulkSelected")}</p>
      {adminsQ.isError && <p className="mt-2 text-[12px] text-danger">{t("common.error")}</p>}
      {error && <p className="mt-2 text-[12px] text-danger">{error}</p>}
    </Dialog>
  );
}
