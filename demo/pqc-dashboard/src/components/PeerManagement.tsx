import { useState, useEffect } from "react";
import { invoke } from "@tauri-apps/api/core";

export function PeerManagement() {
  const [keys, setKeys] = useState<Record<string, string>>({});
  const [remoteIp, setRemoteIp] = useState("");
  const [isServing, setIsServing] = useState(false);
  const [status, setStatus] = useState("");

  useEffect(() => {
    refreshKeys();
  }, []);

  const refreshKeys = async () => {
    try {
      const k = await invoke<Record<string, string>>("get_local_keys");
      setKeys(k);
    } catch (err) {
      console.error(err);
    }
  };

  const handleStartServer = async () => {
    try {
      await invoke("start_key_server");
      setIsServing(true);
      setStatus("Key server running on port 8000");
    } catch (err) {
      setStatus(`Error: ${err}`);
    }
  };

  const handleAutoConnect = async () => {
    if (!remoteIp) {
      setStatus("Please enter a remote IP");
      return;
    }
    setStatus("Fetching keys...");
    try {
      await invoke("fetch_remote_keys", { remoteIp });
      setStatus("Keys fetched! Ready to connect or add peer.");
      refreshKeys();
    } catch (err) {
      setStatus(`Error: ${err}`);
    }
  };

  const handleAddPeer = async () => {
    // If we are the server, we add the client keys we just fetched
    const kyber = keys.client_kyber;
    const dilithium = keys.client_dilithium;
    
    if (!kyber || !dilithium) {
      setStatus("No client keys found in demo/keys/. Fetch them first!");
      return;
    }

    setStatus("Adding peer to server...");
    try {
      await invoke("add_peer", { 
        kyberPub: kyber, 
        dilithiumPub: dilithium, 
        allowedIp: "10.100.0.2/32" 
      });
      setStatus("Peer added successfully!");
    } catch (err) {
      setStatus(`Error: ${err}`);
    }
  };

  return (
    <div className="bg-slate-800 p-4 rounded-lg shadow border border-slate-700 mt-4">
      <h2 className="text-lg font-semibold mb-4 text-slate-200">Peer Management</h2>
      
      <div className="grid grid-cols-1 gap-4">
        <div className="space-y-2">
          <label className="text-sm font-medium text-slate-400">Local Public Keys</label>
          <div className="bg-slate-900 p-2 rounded text-xs break-all border border-slate-700">
            <div className="mb-2">
              <span className="text-cyan-400 font-bold uppercase">Kyber:</span>
              <p className="mt-1 opacity-80">{keys.kyber || keys.server_kyber || "Not generated yet"}</p>
            </div>
            <div>
              <span className="text-purple-400 font-bold uppercase">Dilithium:</span>
              <p className="mt-1 opacity-80">{keys.dilithium || keys.server_dilithium || "Not generated yet"}</p>
            </div>
          </div>
          <button 
            onClick={refreshKeys}
            className="text-xs text-blue-400 hover:text-blue-300 underline"
          >
            Refresh Keys
          </button>
        </div>

        <div className="border-t border-slate-700 pt-4">
          <label className="text-sm font-medium text-slate-400 block mb-2">Automated Exchange</label>
          <div className="flex gap-2 mb-2">
            <input 
              type="text" 
              placeholder="Remote IP (e.g. 192.168.1.5)" 
              value={remoteIp}
              onChange={(e) => setRemoteIp(e.target.value)}
              className="flex-1 bg-slate-900 border border-slate-700 rounded px-3 py-1 text-sm focus:outline-none focus:ring-1 focus:ring-blue-500"
            />
            <button 
              onClick={handleAutoConnect}
              className="bg-cyan-700 hover:bg-cyan-600 text-white px-3 py-1 rounded text-sm transition-colors"
            >
              Auto-Fetch
            </button>
          </div>
          <div className="flex gap-2 mb-2">
            <button 
              onClick={handleAddPeer}
              className="flex-1 bg-purple-700 hover:bg-purple-600 text-white py-1 rounded text-sm transition-colors"
            >
              Add Fetched Peer (to Server)
            </button>
          </div>
          <button 
            onClick={handleStartServer}
            disabled={isServing}
            className={`w-full py-1 rounded text-sm transition-colors ${isServing ? 'bg-green-800 text-green-200 cursor-not-allowed' : 'bg-slate-700 hover:bg-slate-600 text-slate-200'}`}
          >
            {isServing ? "Sharing Keys (Port 8000)" : "Share My Keys via Network"}
          </button>
        </div>

        {status && (
          <div className="text-xs mt-2 py-1 px-2 bg-slate-900 border border-blue-900/50 text-blue-300 rounded">
            {status}
          </div>
        )}
      </div>
    </div>
  );
}
