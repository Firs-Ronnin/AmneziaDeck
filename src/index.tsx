import { definePlugin, routerHook } from "@decky/api";
import { FaShieldAlt } from "react-icons/fa";
import { Panel, PanelTitle } from "./Panel";
import { Settings, settingsRoute } from "./Settings";

export default definePlugin(() => {
  routerHook.addRoute(settingsRoute, Settings);
  return {
    name: "Amnezia Decky",
    titleView: <PanelTitle />,
    content: <Panel />,
    icon: <FaShieldAlt />,
    onDismount: () => routerHook.removeRoute(settingsRoute),
  };
});
