import { useState, useEffect } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

export function TunnelControls() {
  const [role, setRole] = useState<"server" | "client">("client");
  const [status, setStatus] = useState<"disconnected" | "starting" | "connected">("disconnected");
  const [eth0Ip, setEth0Ip] = useState<string>("");

  useEffect(() => {
    invoke<string>("get_tunnel_status").then((res) => {
      setStatus(res as "connected" | "disconnected");
    }).catch(console.error);

    invoke<string>("get_eth0_ip").then((res) => {
      setEth0Ip(res);
    }).catch(console.error);

    const unlistenStatus = listen<string>("pqc://status", (event) => {
      setStatus(event.payload as "connected" | "disconnected");
    });

    return () => {
      unlistenStatus.then(f => f());
    };
  }, []);

  const handleStart = async () => {
    if (status !== "disconnected") return;
    setStatus("starting");
    window.dispatchEvent(new Event("tunnel-starting"));
    try {
      await invoke("start_tunnel", { role });
    } catch (err) {
      console.error(err);
      setStatus("disconnected");
    }
  };

  const handleStop = async () => {
    if (status === "disconnected") return;
    try {
      await invoke("stop_tunnel");
    } catch (err) {
      console.error(err);
    }
  };

  return (
    <div className="bg-slate-800 p-4 rounded-lg shadow border border-slate-700">
      <h2 className="text-lg font-semibold mb-4 text-slate-200">Controls</h2>
      
      <div className="flex gap-4 mb-4">
        <label className="flex items-center gap-2 cursor-pointer">
          <input 
            type="radio" 
            name="role" 
            value="server" 
            checked={role === "server"} 
            onChange={() => setRole("server")}
            disabled={status !== "disconnected"}
            className="text-blue-500 focus:ring-blue-500 bg-slate-700 border-slate-600"
          />
          <span>Server</span>
        </label>
        <label className="flex items-center gap-2 cursor-pointer">
          <input 
            type="radio" 
            name="role" 
            value="client" 
            checked={role === "client"} 
            onChange={() => setRole("client")}
            disabled={status !== "disconnected"}
            className="text-blue-500 focus:ring-blue-500 bg-slate-700 border-slate-600"
          />
          <span>Client (WSL2)</span>
        </label>
      </div>

      <div className="flex gap-3 mb-4">
        <button
          onClick={handleStart}
          disabled={status !== "disconnected"}
          className="flex-1 bg-blue-600 hover:bg-blue-500 disabled:bg-slate-600 disabled:cursor-not-allowed text-white py-2 px-4 rounded font-medium transition-colors"
        >
          Start Tunnel
        </button>
        <button
          onClick={handleStop}
          disabled={status === "disconnected"}
          className="flex-1 bg-red-600 hover:bg-red-500 disabled:bg-slate-600 disabled:cursor-not-allowed text-white py-2 px-4 rounded font-medium transition-colors"
        >
          Stop Tunnel
        </button>
      </div>

      <div className="text-sm text-slate-400 bg-slate-900 p-2 rounded">
        <strong>WSL2 eth0 IP:</strong> {eth0Ip || "Loading..."}
      </div>
    </div>
  );
}
