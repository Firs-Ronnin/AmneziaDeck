import { callable, toaster } from "@decky/api";
import { useEffect, useRef, useState } from "react";

export interface Profile {
  id: string;
  name: string;
  kind: "vless" | "hysteria2" | "trojan" | "shadowsocks" | "vmess"
    | "socks5" | "http" | "https" | "wireguard" | "openvpn";
  active: boolean;
  subscription_id: string | null;
  retired: boolean;
}

export interface Subscription {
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

export interface Status {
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

export interface Result {
  ok: boolean;
  message: string;
  status: Status;
}

export interface UpdateCheck {
  current: string;
  update: { version: string; url: string; hash: string } | null;
  error: string | null;
}

export type Run = (label: string, action: () => Promise<Result>) => Promise<boolean>;

const getStatus = callable<[], Status>("get_status");
export const connect = callable<[string], Result>("connect_profile");
export const disconnect = callable<[], Result>("disconnect_active");
export const saveProfile = callable<[string, string, "auto"], Result>("save_profile");
export const importFile = callable<[string, string, "auto"], Result>("import_profile_from_path");
export const deleteProfile = callable<[string], Result>("delete_profile");
export const addSubscription = callable<[string, string, string], Result>("add_subscription");
export const refreshSubscription = callable<[string], Result>("refresh_subscription");
export const setIntervalHours = callable<[string, string], Result>("set_subscription_interval");
export const deleteSubscription = callable<[string], Result>("delete_subscription");

export const checkUpdate = callable<[], UpdateCheck>("check_update");

// The same internal call the Decky store uses. Decky asks for confirmation, then verifies the hash.
// It is not part of @decky/api, so a future Decky release may change it.
export async function installUpdate({ version, url, hash }: NonNullable<UpdateCheck["update"]>) {
  const updateType = 2;
  const { DeckyBackend } = window as unknown as {
    DeckyBackend: { call(route: string, ...args: unknown[]): Promise<void> };
  };
  await DeckyBackend.call("utilities/install_plugin", url, "OwlTun", version, hash, updateType);
}

// Shown until the first poll when the user moves between the panel and settings pages.
let lastStatus: Status | null = null;

// Each screen polls only while it is open. The backend serializes actions from different screens.
export function useBackend() {
  const [status, setStatus] = useState<Status | null>(lastStatus);
  const [busy, setBusy] = useState("");
  const [pollError, setPollError] = useState("");
  const [actionError, setActionError] = useState("");
  const actionPending = useRef(false);
  const revision = useRef(0);

  const update = (next: Status) => {
    lastStatus = next;
    setStatus(next);
  };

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
          update(next);
          setPollError("");
        }
      } catch {
        if (!disposed && before === revision.current) setPollError("Backend unavailable.");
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

  const run: Run = async (label, action) => {
    if (actionPending.current) return false;
    actionPending.current = true;
    revision.current++;
    setBusy(label);
    setActionError("");
    try {
      const result = await action();
      update(result.status);
      if (!result.ok) setActionError(result.message);
      toaster.toast({ title: "OwlTun", body: result.message });
      return result.ok;
    } catch {
      setActionError("Backend unavailable. Reload the plugin and try again.");
      return false;
    } finally {
      actionPending.current = false;
      setBusy("");
    }
  };

  return { status, busy, error: actionError || pollError, run };
}
