import { TunnelControls } from "./components/TunnelControls";
import { TunnelStatus } from "./components/TunnelStatus";
import { LogStream } from "./components/LogStream";
import { BenchmarkPanel } from "./components/BenchmarkPanel";
import { WireFormatPanel } from "./components/WireFormatPanel";
import { PeerManagement } from "./components/PeerManagement";

function App() {
  return (
    <div className="min-h-screen bg-slate-900 text-slate-200 flex flex-col font-sans">
      <header className="bg-slate-950 border-b border-slate-800 p-4 flex justify-between items-center shrink-0">
        <div className="flex items-center gap-3">
          <div className="w-8 h-8 bg-blue-600 rounded flex items-center justify-center text-white font-bold shadow-lg">
            PQ
          </div>
          <h1 className="text-xl font-bold text-white tracking-tight">PQC WireGuard Dashboard</h1>
        </div>
        <TunnelStatus />
      </header>

      <main className="flex-1 overflow-hidden p-6 gap-6 flex flex-col md:flex-row">
        {/* Left Column */}
        <div className="flex flex-col gap-6 w-full md:w-1/3 min-w-[300px] overflow-y-auto pr-2 custom-scrollbar">
          <TunnelControls />
          <PeerManagement />
          <BenchmarkPanel />
          <WireFormatPanel />
        </div>

        {/* Right Column */}
        <div className="flex flex-col w-full md:w-2/3 h-full min-h-[400px]">
          <LogStream />
        </div>
      </main>
    </div>
  );
}

export default App;
