import { callable, definePlugin, toaster } from "@decky/api";
import { ButtonItem, ConfirmModal, DropdownItem, PanelSection, PanelSectionRow, TextField, showModal } from "@decky/ui";
import type { ReactNode } from "react";
import { useEffect, useRef, useState } from "react";
import { FaShieldAlt } from "react-icons/fa";

interface Profile {
  id: string;
  name: string;
  kind: "vless" | "wireguard" | "openvpn" | "amneziawg";
  active: boolean;
  subscription_id: string | null;
  retired: boolean;
}

interface Subscription {
  id: string;
  name: string;
  hours: number | null;
  provider_hours: number | null;
  effective_hours: number;
  updated_at: number | null;
  next_refresh: number;
  count: number;
  skipped: number;
  error: string | null;
}

interface Status {
  connected: boolean;
  active_profile_name: string | null;
  active_profile_kind: Profile["kind"] | null;
  last_error: string | null;
  last_output: string | null;
  last_handshake: string | null;
  profiles: Profile[];
  subscriptions: Subscription[];
  capabilities: Record<string, string | null>;
  notes: string[];
}

interface Result {
  ok: boolean;
  message: string;
  status: Status;
}

const getStatus = callable<[], Status>("get_status");
const connect = callable<[string], Result>("connect_profile");
const disconnect = callable<[], Result>("disconnect_active");
const saveProfile = callable<[string, string, "auto"], Result>("save_profile");
const importFile = callable<[string, string, "auto"], Result>("import_profile_from_path");
const deleteProfile = callable<[string], Result>("delete_profile");
const addSubscription = callable<[string, string, string], Result>("add_subscription");
const refreshSubscription = callable<[string], Result>("refresh_subscription");
const setIntervalHours = callable<[string, string], Result>("set_subscription_interval");
const deleteSubscription = callable<[string], Result>("delete_subscription");
const storageKey = "amnezia-decky-primary-profile-id";

function Action({ children, onClick, disabled }: {
  children: ReactNode;
  onClick: () => void;
  disabled?: boolean;
}) {
  return (
    <PanelSectionRow>
      <ButtonItem layout="below" disabled={disabled} onClick={onClick}>{children}</ButtonItem>
    </PanelSectionRow>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <PanelSection>
      <Action onClick={() => setOpen(!open)}>{open ? "Hide " : ""}{title}</Action>
      {open && children}
    </PanelSection>
  );
}

function confirmRemoval(name: string, remove: () => void) {
  showModal(
    <ConfirmModal strTitle="Remove saved item" strDescription={name}
      strOKButtonText="Remove" bDestructiveWarning onOK={remove} />,
  );
}

function SubscriptionSettings({ item, busy, run }: {
  item: Subscription;
  busy: boolean;
  run: (label: string, action: () => Promise<Result>) => Promise<boolean>;
}) {
  const [hours, setHours] = useState(item.hours?.toString() ?? "");
  return (
    <>
      <PanelSectionRow>
        <div>
          {item.count} locations · Every {item.effective_hours} h
          {item.skipped > 0 && <div>{item.skipped} unsupported entries skipped</div>}
          {item.error && <div>{item.error}</div>}
          <div>Next attempt: {new Date(item.next_refresh * 1000).toLocaleString()}</div>
        </div>
      </PanelSectionRow>
      <TextField label="Refresh interval (hours)" placeholder={item.provider_hours?.toString() ?? "24"}
        description="Leave blank to follow the provider." value={hours}
        onChange={(event) => setHours(event.target.value)} />
      <Action disabled={busy || hours === (item.hours?.toString() ?? "")}
        onClick={() => void run("Saving interval", () => setIntervalHours(item.id, hours))}>
        Save interval
      </Action>
      <Action disabled={busy} onClick={() => void run("Updating subscription", () => refreshSubscription(item.id))}>
        Update now
      </Action>
      <Action disabled={busy} onClick={() => confirmRemoval(item.name, () => {
        void run("Removing subscription", () => deleteSubscription(item.id));
      })}>Remove subscription</Action>
    </>
  );
}

function Content() {
  const [status, setStatus] = useState<Status | null>(null);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [importError, setImportError] = useState("");
  const [selectedId, setSelectedId] = useState(() => localStorage.getItem(storageKey) ?? "");
  const [profileToRemove, setProfileToRemove] = useState("");
  const [subscriptionId, setSubscriptionId] = useState("");
  const [input, setInput] = useState("");
  const [name, setName] = useState("");
  const [interval, setInterval] = useState("");
  const [filePath, setFilePath] = useState("");
  const actionPending = useRef(false);
  const revision = useRef(0);

  useEffect(() => {
    let disposed = false;
    let loading = false;
    const poll = async () => {
      if (loading || actionPending.current) return;
      const before = revision.current;
      loading = true;
      try {
        const next = await getStatus();
        if (!disposed && before === revision.current) {
          setStatus(next);
          setError("");
        }
      } catch {
        if (!disposed && before === revision.current) setError("Backend unavailable.");
      } finally {
        loading = false;
      }
    };
    void poll();
    const timer = window.setInterval(() => void poll(), 5000);
    return () => {
      disposed = true;
      window.clearInterval(timer);
    };
  }, []);

  const run = async (
    label: string,
    action: () => Promise<Result>,
    reportError: (message: string) => void = setError,
  ) => {
    if (actionPending.current) return false;
    actionPending.current = true;
    revision.current++;
    setBusy(label);
    try {
      const result = await action();
      setStatus(result.status);
      reportError(result.ok ? "" : result.message);
      toaster.toast({ title: "Amnezia Decky", body: result.message });
      return result.ok;
    } catch {
      reportError("Backend unavailable. Reload the plugin and try again.");
      return false;
    } finally {
      actionPending.current = false;
      setBusy("");
    }
  };

  const profiles = status?.profiles ?? [];
  const subscriptions = status?.subscriptions ?? [];
  const locations = profiles.filter((profile) => profile.kind !== "amneziawg" && !profile.retired);
  const selected = locations.find((profile) => profile.id === selectedId) ?? locations[0];
  const selectedSubscription = subscriptions.find((item) => item.id === subscriptionId) ?? subscriptions[0];
  const manual = profiles.filter((profile) => !profile.subscription_id);
  const remove = manual.find((profile) => profile.id === profileToRemove) ?? manual[0];
  const isSubscription = /^https:/i.test(input.trim());
  const locationOptions = locations.map((profile) => {
    const source = subscriptions.find((item) => item.id === profile.subscription_id);
    return { data: profile.id, label: source ? `${profile.name} · ${source.name}` : profile.name };
  });

  return (
    <>
      <PanelSection title="Connection">
        <PanelSectionRow>
          <div role="status">
            {busy || (status?.connected
              ? `${status.active_profile_kind === "vless" ? "TUN active" : "Connected"} · ${status.active_profile_name}`
              : status ? "Disconnected" : "Loading")}
            {(error || status?.last_error) && <div>{error || status?.last_error}</div>}
          </div>
        </PanelSectionRow>
        {selected && (
          <PanelSectionRow>
            <DropdownItem label="Location" rgOptions={locationOptions} selectedOption={selected.id}
              disabled={!!busy} onChange={({ data }) => {
                setSelectedId(data);
                localStorage.setItem(storageKey, data);
              }} />
          </PanelSectionRow>
        )}
        <Action disabled={!!busy || (!status?.connected && !selected)} onClick={() => {
          if (status?.connected) void run("Disconnecting", disconnect);
          else if (selected) void run("Connecting", () => connect(selected.id));
        }}>{status?.connected ? "Disconnect" : "Connect"}</Action>
        {status?.connected && selected && !selected.active && (
          <Action disabled={!!busy} onClick={() => void run("Switching location", () => connect(selected.id))}>
            Switch to {selected.name}
          </Action>
        )}
      </PanelSection>

      <Section title="Add profile or subscription">
        <TextField label="VLESS link or HTTPS subscription URL" bIsPassword value={input}
          onChange={(event) => {
            setInput(event.target.value);
            setImportError("");
          }} />
        <TextField label="Name (optional)" value={name} onChange={(event) => setName(event.target.value)} />
        {isSubscription && (
          <TextField label="Refresh interval (hours)" placeholder="Provider default"
            value={interval} onChange={(event) => setInterval(event.target.value)} />
        )}
        <Action disabled={!!busy || !input.trim()} onClick={async () => {
          setImportError("");
          const ok = await run(isSubscription ? "Importing subscription" : "Saving profile", () =>
            isSubscription ? addSubscription(input, name, interval) : saveProfile(name, input, "auto"),
          setImportError);
          if (ok) {
            setInput("");
            setName("");
            setInterval("");
          }
        }}>{isSubscription ? "Add subscription" : "Add profile"}</Action>
        {importError && <PanelSectionRow><div role="alert">{importError}</div></PanelSectionRow>}
        <TextField label="Config file path (.vless, .conf, .ovpn)" value={filePath}
          onChange={(event) => setFilePath(event.target.value)} />
        <Action disabled={!!busy || !filePath.trim()} onClick={async () => {
          if (await run("Importing file", () => importFile(filePath.trim(), name, "auto"))) {
            setFilePath("");
            setName("");
          }
        }}>Import file</Action>
      </Section>

      {selectedSubscription && (
        <Section title="Manage subscriptions">
          <PanelSectionRow>
            <DropdownItem label="Subscription" selectedOption={selectedSubscription.id} disabled={!!busy}
              rgOptions={subscriptions.map((item) => ({ data: item.id, label: item.name }))}
              onChange={({ data }) => setSubscriptionId(data)} />
          </PanelSectionRow>
          <SubscriptionSettings key={selectedSubscription.id} item={selectedSubscription} busy={!!busy} run={run} />
        </Section>
      )}

      {remove && (
        <Section title="Manage saved profiles">
          <PanelSectionRow>
            <DropdownItem label="Profile" selectedOption={remove.id} disabled={!!busy}
              rgOptions={manual.map((item) => ({ data: item.id,
                label: item.kind === "amneziawg" ? `${item.name} (unsupported)` : item.name,
              }))}
              onChange={({ data }) => setProfileToRemove(data)} />
          </PanelSectionRow>
          <Action disabled={!!busy} onClick={() => confirmRemoval(remove.name, () => {
            void run("Removing profile", () => deleteProfile(remove.id));
          })}>Remove profile</Action>
        </Section>
      )}

      <Section title="Diagnostics">
        <PanelSectionRow>
          <div>
            {Object.entries(status?.capabilities ?? {}).map(([key, path]) => (
              <div key={key}>{key}: {path ? "Available" : "Missing"}</div>
            ))}
            {status?.last_handshake && <div>Latest handshake: {status.last_handshake}</div>}
            {status?.notes.map((note) => <div key={note}>{note}</div>)}
            {status?.last_output && <pre style={{ whiteSpace: "pre-wrap" }}>{status.last_output}</pre>}
          </div>
        </PanelSectionRow>
      </Section>
    </>
  );
}

export default definePlugin(() => ({
  name: "Amnezia Decky",
  titleView: <div>Amnezia Decky</div>,
  content: <Content />,
  icon: <FaShieldAlt />,
}));
