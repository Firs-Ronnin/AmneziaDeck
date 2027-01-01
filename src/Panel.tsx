import { ButtonItem, DialogButton, DropdownItem, Focusable, Navigation, PanelSection, PanelSectionRow, staticClasses } from "@decky/ui";
import type { ReactNode } from "react";
import { useState } from "react";
import { FaCog } from "react-icons/fa";
import { connect, disconnect, useBackend } from "./backend";
import { settingsRoute } from "./Settings";

const locationKey = "owltun-location";
const sourceKey = "owltun-source";
const allSources = "all";
const manualSource = "manual";

const protocolLabels = {
  vless: "VLESS", hysteria2: "Hysteria 2", trojan: "Trojan", shadowsocks: "Shadowsocks",
  vmess: "VMess", wireguard: "WireGuard", openvpn: "OpenVPN",
  socks5: "SOCKS5", http: "HTTP", https: "HTTPS",
} as const;

function openSettings() {
  Navigation.Navigate(settingsRoute);
  Navigation.CloseSideMenus();
}

export function PanelTitle() {
  return (
    <Focusable className={staticClasses.Title}
      style={{ display: "flex", alignItems: "center", width: "100%", padding: 0, boxShadow: "none" }}>
      <div style={{ flex: 1 }}>OwlTun</div>
      <DialogButton aria-label="Settings" onClick={openSettings}
        style={{ display: "flex", alignItems: "center", justifyContent: "center", width: 40, minWidth: 0, height: 28, padding: 0 }}>
        <FaCog />
      </DialogButton>
    </Focusable>
  );
}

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

export function Panel() {
  const { status, busy, error, run } = useBackend();
  const [locationId, setLocationId] = useState(() => localStorage.getItem(locationKey) ?? "");
  const [sourceId, setSourceId] = useState(() => localStorage.getItem(sourceKey) ?? allSources);

  const available = (status?.profiles ?? []).filter((profile) => !profile.retired);
  // Only sources with usable locations are offered, so the location list is never empty.
  const sources = (status?.subscriptions ?? [])
    .filter((item) => available.some((profile) => profile.subscription_id === item.id))
    .map((item) => ({ data: item.id, label: item.name }));
  if (available.some((profile) => !profile.subscription_id)) {
    sources.push({ data: manualSource, label: "Added manually" });
  }
  const source = sources.length > 1 && sources.some((item) => item.data === sourceId) ? sourceId : allSources;
  const locations = source === allSources
    ? available
    : available.filter((profile) => (profile.subscription_id ?? manualSource) === source);
  const selected = locations.find((profile) => profile.id === locationId) ?? locations[0];
  const locationOptions = locations.map((profile) => {
    const origin = source === allSources && sources.length > 1
      ? sources.find((item) => item.data === profile.subscription_id)
      : undefined;
    const name = `${profile.name} · ${protocolLabels[profile.kind]}`;
    return { data: profile.id, label: origin ? `${name} · ${origin.label}` : name };
  });
  const message = error || status?.last_error;
  const displayedKind = status?.connected ? status.active_profile_kind : selected?.kind;

  return (
    <PanelSection title="Connection">
      <PanelSectionRow>
        <div role="status">
          {busy || (status?.connected
            ? `${status.active_profile_kind === "wireguard" || status.active_profile_kind === "openvpn" ? "Connected" : "TUN active"} · ${status.active_profile_name}`
            : status ? "Disconnected" : "Loading")}
          {message && <div>{message}</div>}
          {(displayedKind === "http" || displayedKind === "https") && (
            <div>HTTP proxy supports TCP only.</div>
          )}
        </div>
      </PanelSectionRow>
      {sources.length > 1 && (
        <PanelSectionRow>
          <DropdownItem label="Source" selectedOption={source} disabled={!!busy}
            rgOptions={[{ data: allSources, label: "All" }, ...sources]}
            onChange={({ data }) => {
              setSourceId(data);
              localStorage.setItem(sourceKey, data);
            }} />
        </PanelSectionRow>
      )}
      {selected && (
        <PanelSectionRow>
          <DropdownItem label="Location" rgOptions={locationOptions} selectedOption={selected.id}
            disabled={!!busy} onChange={({ data }) => {
              setLocationId(data);
              localStorage.setItem(locationKey, data);
            }} />
        </PanelSectionRow>
      )}
      {(status?.connected || selected) && (
        <Action disabled={!!busy} onClick={() => {
          if (status?.connected) void run("Disconnecting", disconnect);
          else if (selected) void run("Connecting", () => connect(selected.id));
        }}>{status?.connected ? "Disconnect" : "Connect"}</Action>
      )}
      {status?.connected && selected && !selected.active && (
        <Action disabled={!!busy} onClick={() => void run("Switching location", () => connect(selected.id))}>
          Switch to {selected.name}
        </Action>
      )}
      {status && !selected && <Action onClick={openSettings}>Add profile</Action>}
    </PanelSection>
  );
}
