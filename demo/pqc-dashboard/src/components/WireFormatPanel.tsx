import { useState } from "react";

export function WireFormatPanel() {
  const [openSection, setOpenSection] = useState<1 | 2 | null>(1);

  const copyFilter = () => {
    navigator.clipboard.writeText("udp.port == 51820 && udp.length > 1100");
  };

  return (
    <div className="bg-slate-800 p-4 rounded-lg shadow border border-slate-700">
      <h2 className="text-lg font-semibold mb-4 text-slate-200">Wire Format Reference</h2>

      <div className="bg-blue-900/40 border border-blue-800 p-3 rounded mb-4">
        <p className="text-sm text-blue-200">
          Standard WireGuard ephemeral key: <strong className="text-white">32 bytes</strong> (X25519)
          <br />
          ML-KEM-768 public key: <strong className="text-white">1184 bytes</strong> | ciphertext: <strong className="text-white">1088 bytes</strong>
        </p>
      </div>

      <div className="mb-4">
        <div className="flex justify-between items-center mb-2">
          <span className="text-sm font-medium text-slate-300">Wireshark Filter:</span>
          <button onClick={copyFilter} className="text-xs bg-slate-700 hover:bg-slate-600 px-2 py-1 rounded text-slate-200 transition-colors">Copy Filter</button>
        </div>
        <pre className="bg-black p-2 rounded text-sm text-green-400 font-mono border border-slate-700 overflow-x-auto">
          udp.port == 51820 && udp.length &gt; 1100
        </pre>
      </div>

      <div className="space-y-2">
        <div className="border border-slate-700 rounded overflow-hidden">
          <button 
            className="w-full text-left px-4 py-2 bg-slate-750 hover:bg-slate-700 font-medium text-sm text-slate-200 flex justify-between items-center"
            onClick={() => setOpenSection(openSection === 1 ? null : 1)}
          >
            <span>Message 1 (Initiator → Responder) - Total 5944 bytes</span>
            <span>{openSection === 1 ? "▼" : "▶"}</span>
          </button>
          {openSection === 1 && (
            <div className="p-3 bg-slate-900 overflow-x-auto">
              <table className="w-full text-left text-sm text-slate-300">
                <thead>
                  <tr className="border-b border-slate-700 text-slate-400">
                    <th className="pb-2 font-medium">Field</th>
                    <th className="pb-2 font-medium">Offset</th>
                    <th className="pb-2 font-medium">Size (bytes)</th>
                  </tr>
                </thead>
                <tbody>
                  <tr className="border-b border-slate-800">
                    <td className="py-2">Type</td><td>0</td><td>4</td>
                  </tr>
                  <tr className="border-b border-slate-800">
                    <td className="py-2">Sender Index</td><td>4</td><td>4</td>
                  </tr>
                  <tr className="border-b border-slate-800">
                    <td className="py-2">Ephemeral Kyber PubKey</td><td>8</td><td>1184</td>
                  </tr>
                  <tr className="border-b border-slate-800">
                    <td className="py-2">Dilithium Signature</td><td>1192</td><td>2420</td>
                  </tr>
                  <tr className="border-b border-slate-800">
                    <td className="py-2">Static/Encrypted Data</td><td>3612</td><td>2316</td>
                  </tr>
                  <tr>
                    <td className="py-2">MACs</td><td>5928</td><td>16</td>
                  </tr>
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="border border-slate-700 rounded overflow-hidden">
          <button 
            className="w-full text-left px-4 py-2 bg-slate-750 hover:bg-slate-700 font-medium text-sm text-slate-200 flex justify-between items-center"
            onClick={() => setOpenSection(openSection === 2 ? null : 2)}
          >
            <span>Message 2 (Responder → Initiator) - Total 1148 bytes</span>
            <span>{openSection === 2 ? "▼" : "▶"}</span>
          </button>
          {openSection === 2 && (
            <div className="p-3 bg-slate-900 overflow-x-auto">
              <table className="w-full text-left text-sm text-slate-300">
                <thead>
                  <tr className="border-b border-slate-700 text-slate-400">
                    <th className="pb-2 font-medium">Field</th>
                    <th className="pb-2 font-medium">Offset</th>
                    <th className="pb-2 font-medium">Size (bytes)</th>
                  </tr>
                </thead>
                <tbody>
                  <tr className="border-b border-slate-800">
                    <td className="py-2">Type</td><td>0</td><td>4</td>
                  </tr>
                  <tr className="border-b border-slate-800">
                    <td className="py-2">Sender Index</td><td>4</td><td>4</td>
                  </tr>
                  <tr className="border-b border-slate-800">
                    <td className="py-2">Receiver Index</td><td>8</td><td>4</td>
                  </tr>
                  <tr className="border-b border-slate-800">
                    <td className="py-2">Kyber Ciphertext</td><td>12</td><td>1088</td>
                  </tr>
                  <tr className="border-b border-slate-800">
                    <td className="py-2">Encrypted Empty/Padding</td><td>1100</td><td>32</td>
                  </tr>
                  <tr>
                    <td className="py-2">MACs</td><td>1132</td><td>16</td>
                  </tr>
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
