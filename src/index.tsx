import { callable, definePlugin, toaster } from "@decky/api";
import { ButtonItem, PanelSection, PanelSectionRow } from "@decky/ui";
import type { CSSProperties, ChangeEvent, ReactNode } from "react";
import { Fragment, useEffect, useRef, useState } from "react";
import { FaShieldAlt } from "react-icons/fa";

type ProfileKind = "vless" | "wireguard" | "openvpn";
type KindHint = ProfileKind | "auto";

interface ProfileSummary {
  id: string;
  name: string;
  kind: ProfileKind | "amneziawg";
  interface_name: string;
  config_path: string;
  created_at: string;
  updated_at: string;
  active: boolean;
}

interface PluginStatus {
  connected: boolean;
  active_profile_id: string | null;
  active_profile_name: string | null;
  active_profile_kind: ProfileKind | null;
  connected_at: string | null;
  last_error: string | null;
  last_output: string | null;
  last_handshake: string | null;
  profiles: ProfileSummary[];
  capabilities: Record<string, string | null>;
  notes: string[];
}

interface ActionResult {
  ok: boolean;
  message: string;
  status: PluginStatus;
}

const getStatus = callable<[], PluginStatus>("get_status");
const saveProfile = callable<[string, string, KindHint], ActionResult>("save_profile");
const importProfileFromPath = callable<[string, string, KindHint], ActionResult>(
  "import_profile_from_path",
);
const connectProfile = callable<[string], ActionResult>("connect_profile");
const disconnectActive = callable<[], ActionResult>("disconnect_active");
const deleteProfile = callable<[string], ActionResult>("delete_profile");

const cardStyle: CSSProperties = {
  width: "100%",
  padding: "14px",
  borderRadius: "10px",
  background: "rgba(255, 255, 255, 0.05)",
  border: "1px solid rgba(255, 255, 255, 0.08)",
  boxSizing: "border-box",
};

const formControlStyle: CSSProperties = {
  width: "100%",
  padding: "10px 12px",
  borderRadius: "8px",
  border: "1px solid rgba(255, 255, 255, 0.12)",
  background: "rgba(0, 0, 0, 0.22)",
  color: "inherit",
  boxSizing: "border-box",
  marginBottom: "10px",
};

const actionButtonStyle = (danger = false, disabled = false): CSSProperties => ({
  border: "none",
  borderRadius: "999px",
  padding: "8px 14px",
  background: danger ? "#912f2f" : "#1d5f74",
  color: "#ffffff",
  cursor: disabled ? "default" : "pointer",
  fontWeight: 600,
  opacity: disabled ? 0.55 : 1,
});

const PRIMARY_PROFILE_STORAGE_KEY = "amnezia-decky-primary-profile-id";

interface ActionPillProps {
  children: ReactNode;
  danger?: boolean;
  disabled?: boolean;
}

function ActionPill({ children, danger = false, disabled = false }: ActionPillProps) {
  return (
    <span aria-disabled={disabled} style={actionButtonStyle(danger, disabled)}>
      {children}
    </span>
  );
}

interface CollapsiblePanelSectionProps {
  children: ReactNode;
  expanded: boolean;
  onToggle: () => void;
  summary?: string;
  title: string;
}

function CollapsiblePanelSection({
  children,
  expanded,
  onToggle,
  summary,
  title,
}: CollapsiblePanelSectionProps) {
  return (
    <PanelSection title={title}>
      <PanelSectionRow>
        <ButtonItem layout="below" onClick={onToggle}>
          {expanded ? "Collapse" : "Expand"} {title}
          {summary ? ` · ${summary}` : ""}
        </ButtonItem>
      </PanelSectionRow>
      {expanded ? children : null}
    </PanelSection>
  );
}

function describeCapability(pathValue: string | null): string {
  return pathValue ? `found: ${pathValue}` : "missing";
}

function getErrorMessage(error: unknown): string {
  if (error instanceof Error) {
    return error.message;
  }

  return String(error);
}

function Content() {
  const [status, setStatus] = useState<PluginStatus | null>(null);
  const [busyLabel, setBusyLabel] = useState<string>("");
  const [profileName, setProfileName] = useState<string>("");
  const [profileKind, setProfileKind] = useState<KindHint>("auto");
  const [configText, setConfigText] = useState<string>("");
  const [configPath, setConfigPath] = useState<string>("");
  const [pluginError, setPluginError] = useState<string>("");
  const [importExpanded, setImportExpanded] = useState<boolean>(false);
  const [environmentExpanded, setEnvironmentExpanded] = useState<boolean>(false);
  const [notesExpanded, setNotesExpanded] = useState<boolean>(false);
  const [primaryProfileId, setPrimaryProfileId] = useState<string>(() =>
    window.localStorage.getItem(PRIMARY_PROFILE_STORAGE_KEY) ?? "",
  );
  const backgroundErrorRef = useRef<string>("");

  const loadStatus = async (notifyOnError = false) => {
    try {
      const next = await getStatus();
      setStatus(next);
      setPluginError("");
      backgroundErrorRef.current = "";
      return next;
    } catch (error) {
      const message = getErrorMessage(error);
      setPluginError(message);
      if (notifyOnError || backgroundErrorRef.current !== message) {
        toaster.toast({
          title: "Amnezia Decky",
          body: message,
        });
      }
      backgroundErrorRef.current = message;
      return null;
    }
  };

  useEffect(() => {
    let disposed = false;

    const refresh = async () => {
      const next = await loadStatus(false);
      if (!disposed && next) {
        setStatus(next);
      } else if (disposed) {
        return;
      }
      if (!disposed && next === null) {
        const message = backgroundErrorRef.current;
        if (message) {
          setPluginError(message);
        }
      }
    };

    void refresh();
    const intervalId = window.setInterval(() => {
      void refresh();
    }, 5000);

    return () => {
      disposed = true;
      window.clearInterval(intervalId);
    };
  }, []);

  useEffect(() => {
    if (primaryProfileId) {
      window.localStorage.setItem(PRIMARY_PROFILE_STORAGE_KEY, primaryProfileId);
    } else {
      window.localStorage.removeItem(PRIMARY_PROFILE_STORAGE_KEY);
    }
  }, [primaryProfileId]);

  useEffect(() => {
    if (!primaryProfileId || !status) {
      return;
    }

    if (!status.profiles.some((profile) => profile.id === primaryProfileId)) {
      setPrimaryProfileId("");
    }
  }, [primaryProfileId, status]);

  const runAction = async (label: string, action: () => Promise<ActionResult>) => {
    setBusyLabel(label);
    try {
      const result = await action();
      setStatus(result.status);
      setPluginError(result.status.last_error ?? "");
      toaster.toast({
        title: result.ok ? "Amnezia Decky" : "Action failed",
        body: result.message,
      });
      return result;
    } catch (error) {
      const message = getErrorMessage(error);
      setPluginError(message);
      toaster.toast({
        title: "Amnezia Decky",
        body: message,
      });
      throw error;
    } finally {
      setBusyLabel("");
    }
  };

  const onSaveFromText = async () => {
    const result = await runAction("Saving profile", () =>
      saveProfile(profileName, configText, profileKind),
    );

    if (result.ok) {
      setProfileName("");
      setConfigText("");
    }
  };

  const onImportFromPath = async () => {
    const result = await runAction("Importing file", () =>
      importProfileFromPath(configPath, profileName, profileKind),
    );

    if (result.ok) {
      setProfileName("");
      setConfigPath("");
    }
  };

  const primaryProfile =
    status?.profiles.find((profile) => profile.id === primaryProfileId && profile.kind !== "amneziawg") ?? null;

  const onTogglePrimaryProfile = async () => {
    if (!primaryProfile) {
      toaster.toast({
        title: "Amnezia Decky",
        body: "Choose a primary profile first.",
      });
      return;
    }

    if (primaryProfile.active) {
      await runAction("Disconnecting primary profile", () => disconnectActive());
      return;
    }

    await runAction("Connecting primary profile", () => connectProfile(primaryProfile.id));
  };

  return (
    <>
      <PanelSection title="Connection">
        <PanelSectionRow>
          <div style={cardStyle}>
            <div>
              <strong>Status:</strong> {status?.active_profile_kind === "vless" ? "TUN active" : status?.connected ? "Connected" : "Disconnected"}
            </div>
            <div>
              <strong>Profile:</strong> {status?.active_profile_name ?? "None"}
            </div>
            <div>
              <strong>Type:</strong> {status?.active_profile_kind ?? "None"}
            </div>
            <div>
              <strong>Connected at:</strong> {status?.connected_at ?? "n/a"}
            </div>
            <div>
              <strong>Latest handshake:</strong> {status?.last_handshake ?? "n/a"}
            </div>
          </div>
        </PanelSectionRow>
        <PanelSectionRow>
          <ButtonItem
            layout="below"
            disabled={!primaryProfile || busyLabel.length > 0}
            onClick={() => void onTogglePrimaryProfile()}
          >
            {primaryProfile
              ? `${primaryProfile.active ? "Disconnect" : "Connect"} primary: ${primaryProfile.name}`
              : "Choose a primary profile for quick toggle"}
          </ButtonItem>
        </PanelSectionRow>
        <PanelSectionRow>
          <ButtonItem layout="below" onClick={() => void loadStatus(true)}>
            Refresh status
          </ButtonItem>
        </PanelSectionRow>
      </PanelSection>

      <PanelSection title="Saved Profiles">
        {status?.profiles.length ? (
          status.profiles.map((profile) => (
            <Fragment key={profile.id}>
              <PanelSectionRow>
                <div style={cardStyle}>
                  <div>
                    <strong>{profile.name}</strong>
                  </div>
                  <div>Type: {profile.kind === "amneziawg" ? "AmneziaWG (unsupported)" : profile.kind}</div>
                  <div>Interface: {profile.interface_name}</div>
                  <div>Config: {profile.config_path}</div>
                  <div>{profile.active ? "Currently active" : "Inactive"}</div>
                  <div>
                    {primaryProfileId === profile.id ? "Primary profile" : "Not primary"}
                  </div>
                </div>
              </PanelSectionRow>
              <PanelSectionRow>
                <ButtonItem
                  layout="below"
                  disabled={busyLabel.length > 0 || profile.kind === "amneziawg"}
                  onClick={() => void (profile.active
                    ? runAction("Disconnecting", () => disconnectActive())
                    : runAction("Connecting", () => connectProfile(profile.id)))}
                >
                  <ActionPill disabled={busyLabel.length > 0 || profile.kind === "amneziawg"}>
                    {profile.active ? "Disconnect" : "Connect"}
                  </ActionPill>
                </ButtonItem>
              </PanelSectionRow>
              <PanelSectionRow>
                <ButtonItem
                  layout="below"
                  disabled={profile.kind === "amneziawg" || primaryProfileId === profile.id || busyLabel.length > 0}
                  onClick={() => setPrimaryProfileId(profile.id)}
                >
                  <ActionPill disabled={profile.kind === "amneziawg" || primaryProfileId === profile.id || busyLabel.length > 0}>
                    {primaryProfileId === profile.id ? "Primary selected" : "Make primary"}
                  </ActionPill>
                </ButtonItem>
              </PanelSectionRow>
              <PanelSectionRow>
                <ButtonItem
                  layout="below"
                  disabled={busyLabel.length > 0}
                  onClick={() => void runAction("Deleting", () => deleteProfile(profile.id))}
                >
                  <ActionPill danger disabled={busyLabel.length > 0}>
                    Delete
                  </ActionPill>
                </ButtonItem>
              </PanelSectionRow>
            </Fragment>
          ))
        ) : (
          <PanelSectionRow>
            <div style={cardStyle}>No profiles saved yet.</div>
          </PanelSectionRow>
        )}
      </PanelSection>

      <CollapsiblePanelSection
        title="Import Profile"
        expanded={importExpanded}
        onToggle={() => setImportExpanded((value) => !value)}
      >
        <PanelSectionRow>
          <div style={cardStyle}>
            <div style={{ marginBottom: "10px" }}>
              Supports vless:// links, .vless, .conf and .ovpn files.
            </div>
            <input
              aria-label="Profile name"
              placeholder="Profile name (optional for VLESS)"
              style={formControlStyle}
              value={profileName}
              onChange={(event: ChangeEvent<HTMLInputElement>) =>
                setProfileName(event.target.value)
              }
            />
            <select
              aria-label="Profile type"
              style={formControlStyle}
              value={profileKind}
              onChange={(event: ChangeEvent<HTMLSelectElement>) =>
                setProfileKind(event.target.value as KindHint)
              }
            >
              <option value="auto">Auto detect</option>
              <option value="vless">VLESS</option>
              <option value="wireguard">WireGuard</option>
              <option value="openvpn">OpenVPN</option>
            </select>
            <input
              aria-label="Config file path"
              placeholder="/home/deck/Downloads/profile.vless"
              style={formControlStyle}
              value={configPath}
              onChange={(event: ChangeEvent<HTMLInputElement>) =>
                setConfigPath(event.target.value)
              }
            />
            <ButtonItem layout="below" onClick={() => void onImportFromPath()}>
              Import from file path (.vless/.conf/.ovpn)
            </ButtonItem>
            <textarea
              aria-label="Config text"
              placeholder="Paste a vless:// link, .conf or .ovpn here"
              rows={10}
              style={formControlStyle}
              value={configText}
              onChange={(event: ChangeEvent<HTMLTextAreaElement>) =>
                setConfigText(event.target.value)
              }
            />
            <ButtonItem layout="below" onClick={() => void onSaveFromText()}>
              Save pasted config or key
            </ButtonItem>
          </div>
        </PanelSectionRow>
      </CollapsiblePanelSection>

      <CollapsiblePanelSection
        title="Environment"
        expanded={environmentExpanded}
        onToggle={() => setEnvironmentExpanded((value) => !value)}
      >
        <PanelSectionRow>
          <div style={cardStyle}>
            <div>ip: {describeCapability(status?.capabilities.ip ?? null)}</div>
            <div>wg: {describeCapability(status?.capabilities.wg ?? null)}</div>
            <div>wg-quick: {describeCapability(status?.capabilities.wg_quick ?? null)}</div>
            <div>Xray: {status?.capabilities.xray ? "Bundled" : "Missing"}</div>
            <div>TUN: {describeCapability(status?.capabilities.tun ?? null)}</div>
            <div>resolvectl: {describeCapability(status?.capabilities.resolvectl ?? null)}</div>
            <div>openvpn: {describeCapability(status?.capabilities.openvpn ?? null)}</div>
          </div>
        </PanelSectionRow>
      </CollapsiblePanelSection>

      <CollapsiblePanelSection
        title="Notes"
        expanded={notesExpanded}
        onToggle={() => setNotesExpanded((value) => !value)}
        summary={`${(status?.notes ?? []).length} note${(status?.notes ?? []).length === 1 ? "" : "s"}`}
      >
        {pluginError ? (
          <PanelSectionRow>
            <div style={cardStyle}>
              <strong>Plugin error</strong>
              <pre style={{ whiteSpace: "pre-wrap" }}>{pluginError}</pre>
            </div>
          </PanelSectionRow>
        ) : null}
        {(status?.notes ?? []).map((note) => (
          <PanelSectionRow key={note}>
            <div style={cardStyle}>{note}</div>
          </PanelSectionRow>
        ))}
        {status?.last_error ? (
          <PanelSectionRow>
            <div style={cardStyle}>
              <strong>Last error</strong>
              <pre style={{ whiteSpace: "pre-wrap" }}>{status.last_error}</pre>
            </div>
          </PanelSectionRow>
        ) : null}
        {status?.last_output ? (
          <PanelSectionRow>
            <div style={cardStyle}>
              <strong>Last output</strong>
              <pre style={{ whiteSpace: "pre-wrap" }}>{status.last_output}</pre>
            </div>
          </PanelSectionRow>
        ) : null}
        {busyLabel ? (
          <PanelSectionRow>
            <div style={cardStyle}>Working: {busyLabel}</div>
          </PanelSectionRow>
        ) : null}
      </CollapsiblePanelSection>
    </>
  );
}

export default definePlugin(() => {
  return {
    name: "Amnezia Decky",
    titleView: <div>Amnezia Decky</div>,
    content: <Content />,
    icon: <FaShieldAlt />,
    onDismount() {
      console.log("Amnezia Decky unloaded");
    },
  };
});
