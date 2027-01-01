import { ButtonItem, ConfirmModal, DialogBody, DialogControlsSection, DialogControlsSectionHeader, DropdownItem, Field, SidebarNavigation, TextField, showModal } from "@decky/ui";
import type { ReactNode } from "react";
import { useEffect, useState } from "react";
import { FaDownload, FaInfoCircle, FaList, FaPlus, FaSyncAlt } from "react-icons/fa";
import {
  addSubscription, checkUpdate, deleteProfile, deleteSubscription, importFile, installUpdate, refreshSubscription, saveProfile,
  setIntervalHours, useBackend,
} from "./backend";
import type { Run, Subscription, UpdateCheck } from "./backend";

export const settingsRoute = "/owltun/settings";

function Action({ children, onClick, disabled }: {
  children: ReactNode;
  onClick: () => void;
  disabled?: boolean;
}) {
  return <ButtonItem layout="below" disabled={disabled} onClick={onClick}>{children}</ButtonItem>;
}

function Page({ busy, error, children }: { busy: string; error: string; children: ReactNode }) {
  return (
    <DialogBody>
      {(busy || error) && <div role={error ? "alert" : "status"}>{busy || error}</div>}
      {children}
    </DialogBody>
  );
}

function confirmRemoval(name: string, remove: () => void) {
  showModal(
    <ConfirmModal strTitle="Remove saved item" strDescription={name}
      strOKButtonText="Remove" bDestructiveWarning onOK={remove} />,
  );
}

function AddPage() {
  const { busy, error, run } = useBackend();
  const [input, setInput] = useState("");
  const [name, setName] = useState("");
  const [interval, setInterval] = useState("");
  const [filePath, setFilePath] = useState("");
  const [inputKind, setInputKind] = useState<"profile" | "subscription">("profile");
  const isSubscription = inputKind === "subscription";

  return (
    <Page busy={busy} error={error}>
      <DialogControlsSection>
        <TextField label="Name (optional)" value={name} onChange={(event) => setName(event.target.value)} />
      </DialogControlsSection>
      <DialogControlsSection>
        <DialogControlsSectionHeader>Link or subscription</DialogControlsSectionHeader>
        <DropdownItem label="Import type" selectedOption={inputKind} disabled={!!busy}
          rgOptions={[
            { data: "profile", label: "Proxy profile" },
            { data: "subscription", label: "HTTPS subscription" },
          ]}
          onChange={({ data }) => setInputKind(data)} />
        <TextField label={isSubscription ? "HTTPS subscription URL" : "Proxy link"} bIsPassword value={input}
          onChange={(event) => setInput(event.target.value)} />
        {isSubscription && (
          <TextField label="Refresh interval (hours)" placeholder="Provider default"
            value={interval} onChange={(event) => setInterval(event.target.value)} />
        )}
        <Action disabled={!!busy || !input.trim()} onClick={async () => {
          const ok = await run(isSubscription ? "Importing subscription" : "Saving profile", () =>
            isSubscription ? addSubscription(input, name, interval) : saveProfile(name, input, "auto"));
          if (ok) {
            setInput("");
            setName("");
            setInterval("");
          }
        }}>{isSubscription ? "Add subscription" : "Add profile"}</Action>
      </DialogControlsSection>
      <DialogControlsSection>
        <DialogControlsSectionHeader>Config file</DialogControlsSectionHeader>
        <TextField label="Path to a proxy link, WireGuard or OpenVPN file" value={filePath}
          onChange={(event) => setFilePath(event.target.value)} />
        <Action disabled={!!busy || !filePath.trim()} onClick={async () => {
          if (await run("Importing file", () => importFile(filePath.trim(), name, "auto"))) {
            setFilePath("");
            setName("");
          }
        }}>Import file</Action>
      </DialogControlsSection>
    </Page>
  );
}

function SubscriptionSettings({ item, busy, run }: { item: Subscription; busy: boolean; run: Run }) {
  const saved = item.hours?.toString() ?? "";
  const [hours, setHours] = useState(saved);
  return (
    <>
      <Field focusable label={`${item.count} locations · Every ${item.effective_hours} h`}
        description={
          <>
            {item.skipped > 0 && <div>{item.skipped} unsupported entries skipped</div>}
            {item.error && <div>{item.error}</div>}
            <div>Next attempt: {new Date(item.next_refresh * 1000).toLocaleString()}</div>
          </>
        } />
      {/* Field reserves its own row. A bare TextField overlaps the text above it. */}
      <Field label="Refresh interval (hours)" description="Leave blank to follow the provider."
        childrenLayout="below" childrenContainerWidth="max">
        <TextField aria-label="Refresh interval (hours)" placeholder={item.provider_hours?.toString() ?? "24"}
          value={hours} onChange={(event) => setHours(event.target.value)} />
      </Field>
      <Action disabled={busy || hours === saved}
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

function SubscriptionsPage() {
  const { status, busy, error, run } = useBackend();
  const [selectedId, setSelectedId] = useState("");
  const subscriptions = status?.subscriptions ?? [];
  const selected = subscriptions.find((item) => item.id === selectedId) ?? subscriptions[0];

  return (
    <Page busy={busy} error={error}>
      {selected ? (
        <DialogControlsSection>
          <DropdownItem label="Subscription" selectedOption={selected.id} disabled={!!busy}
            rgOptions={subscriptions.map((item) => ({ data: item.id, label: item.name }))}
            onChange={({ data }) => setSelectedId(data)} />
          <SubscriptionSettings key={selected.id} item={selected} busy={!!busy} run={run} />
        </DialogControlsSection>
      ) : <Field focusable label={status ? "No subscriptions" : "Loading"} />}
    </Page>
  );
}

function ProfilesPage() {
  const { status, busy, error, run } = useBackend();
  const profiles = (status?.profiles ?? []).filter((profile) => !profile.subscription_id);

  return (
    <Page busy={busy} error={error}>
      {profiles.map((profile) => (
        <ButtonItem key={profile.id} label={profile.name} disabled={!!busy}
          description={`${profile.kind}${profile.active ? " · Active" : ""}`}
          onClick={() => confirmRemoval(profile.name, () => {
            void run("Removing profile", () => deleteProfile(profile.id));
          })}>Remove</ButtonItem>
      ))}
      {!profiles.length && <Field focusable label={status ? "No manually added profiles" : "Loading"} />}
    </Page>
  );
}

function DiagnosticsPage() {
  const { status, busy, error } = useBackend();
  // Focusable rows let the gamepad scroll through long output.
  return (
    <Page busy={busy} error={error}>
      {!status && <Field focusable label="Loading" />}
      {Object.entries(status?.capabilities ?? {}).map(([key, path]) => (
        <Field key={key} focusable label={key}>{path ? "Available" : "Missing"}</Field>
      ))}
      {status?.last_handshake && <Field focusable label="Latest handshake">{status.last_handshake}</Field>}
      {status?.notes.map((note) => <Field key={note} focusable description={note} />)}
      {status?.last_error && <Field focusable label="Last error" description={status.last_error} />}
      {status?.last_output && (
        <Field focusable label="Last output"
          description={<pre style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{status.last_output}</pre>} />
      )}
    </Page>
  );
}

function UpdatesPage() {
  const [result, setResult] = useState<UpdateCheck | null>(null);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");

  const attempt = async (label: string, failure: string, action: () => Promise<void>) => {
    setBusy(label);
    setError("");
    try {
      await action();
    } catch {
      setError(failure);
    } finally {
      setBusy("");
    }
  };
  const check = () => attempt("Checking for updates", "Backend unavailable.", async () => {
    const next = await checkUpdate();
    setResult(next);
    setError(next.error ?? "");
  });
  useEffect(() => void check(), []);

  const update = result?.update;
  return (
    <Page busy={busy} error={error}>
      <Field focusable label="Installed version">{result?.current || "Unknown"}</Field>
      {result && !result.error && !update && <Field focusable label="No newer release available" />}
      {update && (
        <>
          <Field focusable label="New version"
            description="Updating disconnects the VPN. Profiles and subscriptions are kept.">{update.version}</Field>
          <Action disabled={!!busy} onClick={() => void attempt("Opening Decky installer",
            "Decky could not start the update. Install the ZIP from GitHub manually.", () => installUpdate(update))}>
            Update to {update.version}
          </Action>
        </>
      )}
      <Action disabled={!!busy} onClick={() => void check()}>Check again</Action>
    </Page>
  );
}

const pages = [
  { title: "Add", icon: <FaPlus />, content: <AddPage />, route: `${settingsRoute}/add` },
  { title: "Subscriptions", icon: <FaSyncAlt />, content: <SubscriptionsPage />, route: `${settingsRoute}/subscriptions` },
  { title: "Profiles", icon: <FaList />, content: <ProfilesPage />, route: `${settingsRoute}/profiles` },
  { title: "Diagnostics", icon: <FaInfoCircle />, content: <DiagnosticsPage />, route: `${settingsRoute}/diagnostics` },
  { title: "Updates", icon: <FaDownload />, content: <UpdatesPage />, route: `${settingsRoute}/updates` },
];

export function Settings() {
  return <SidebarNavigation title="OwlTun" showTitle pages={pages} />;
}
