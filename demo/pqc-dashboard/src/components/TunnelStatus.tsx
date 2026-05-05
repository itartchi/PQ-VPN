import { useState, useEffect } from "react";
import { listen } from "@tauri-apps/api/event";
import { invoke } from "@tauri-apps/api/core";

export function TunnelStatus() {
  const [status, setStatus] = useState<"disconnected" | "starting" | "connected">("disconnected");

  useEffect(() => {
    // Initial fetch
    invoke<string>("get_tunnel_status").then((res) => {
      setStatus(res as "connected" | "disconnected");
    }).catch(console.error);

    const unlistenStatus = listen<string>("pqc://status", (event) => {
      setStatus(event.payload as "connected" | "disconnected");
    });

    // We can also listen to start event explicitly if needed, but since our
    // start_tunnel doesn't fire an immediate "starting" event to rust frontend,
    // we manage "starting" locally in TunnelControls or listen to it here if we
    // implemented it. For now, we will handle "starting" mostly in TunnelControls,
    // or through a custom event if we want. Wait, task.md says:
    // "Yellow dot + "Starting..." during the in-between state".
    // We'll export a method to set it, or use a window event. 
    // To keep it simple, we'll let TunnelControls emit a window event for "starting",
    // or just listen to "pqc://status". Wait, I can just use a local custom event.
    
    const handleStarting = () => setStatus("starting");
    window.addEventListener("tunnel-starting", handleStarting);

    return () => {
      unlistenStatus.then(f => f());
      window.removeEventListener("tunnel-starting", handleStarting);
    };
  }, []);

  return (
    <div className="flex items-center gap-2 font-medium">
      {status === "connected" && (
        <>
          <div className="w-3 h-3 rounded-full bg-green-500 animate-pulse"></div>
          <span className="text-green-400">Connected</span>
        </>
      )}
      {status === "disconnected" && (
        <>
          <div className="w-3 h-3 rounded-full bg-gray-500"></div>
          <span className="text-gray-400">Disconnected</span>
        </>
      )}
      {status === "starting" && (
        <>
          <div className="w-3 h-3 rounded-full bg-yellow-500 animate-pulse"></div>
          <span className="text-yellow-400">Starting...</span>
        </>
      )}
    </div>
  );
}
