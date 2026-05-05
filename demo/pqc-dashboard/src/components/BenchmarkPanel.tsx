import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";

export function BenchmarkPanel() {
  const [running, setRunning] = useState(false);
  const [results, setResults] = useState<string | null>(null);

  const handleRun = async () => {
    setRunning(true);
    setResults(null);
    try {
      const res = await invoke<string>("run_benchmark");
      // Extract the lines that contain the PQC benchmark output we care about
      // since the raw 'go test' output will have passing markers, etc.
      setResults(res);
    } catch (err) {
      setResults(`Error: ${err}`);
    } finally {
      setRunning(false);
    }
  };

  const renderResults = () => {
    if (!results) return <div className="text-slate-500 italic">No results yet. Click Run Benchmark.</div>;
    
    // Split lines
    const lines = results.split('\n');
    const displayLines = lines.filter(line => 
      line.includes('Handshake Benchmark') ||
      line.includes('Min:') ||
      line.includes('Max:') ||
      line.includes('Mean:') ||
      line.includes('P95:') ||
      line.includes('ML-KEM-768') ||
      line.includes('Dilithium') ||
      line.includes('Reference:') ||
      line.includes('overhead') ||
      line.includes('---')
    );

    // If parsing fails or displayLines is too short, just render the whole output
    if (displayLines.length < 5) {
      return <pre className="whitespace-pre-wrap">{results}</pre>;
    }

    return (
      <div className="font-mono bg-black p-4 rounded border border-slate-700 text-sm">
        {displayLines.map((line, idx) => {
          let colorClass = "text-slate-300";
          if (line.includes('Handshake Benchmark')) colorClass = "text-blue-400 font-bold";
          else if (line.includes('Min:') || line.includes('Max:') || line.includes('Mean:') || line.includes('P95:')) colorClass = "text-emerald-400";
          else if (line.includes('Reference:') || line.includes('overhead')) colorClass = "text-yellow-400";
          
          return (
            <div key={idx} className={colorClass}>
              {line}
            </div>
          );
        })}
      </div>
    );
  };

  return (
    <div className="bg-slate-800 p-4 rounded-lg shadow border border-slate-700">
      <div className="flex justify-between items-center mb-4">
        <h2 className="text-lg font-semibold text-slate-200">Benchmark</h2>
        <button 
          onClick={handleRun} 
          disabled={running}
          className="bg-blue-600 hover:bg-blue-500 disabled:bg-slate-600 text-white px-4 py-1.5 rounded font-medium text-sm flex items-center transition-colors"
        >
          {running ? (
            <>
              <svg className="animate-spin -ml-1 mr-2 h-4 w-4 text-white" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24">
                <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle>
                <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
              </svg>
              Running...
            </>
          ) : "Run Benchmark"}
        </button>
      </div>
      {renderResults()}
    </div>
  );
}
