import { useState, useEffect, useRef } from "react";
import { listen } from "@tauri-apps/api/event";

interface LogLine {
  line: string;
  timestamp: string;
}

export function LogStream() {
  const [logs, setLogs] = useState<LogLine[]>([]);
  const containerRef = useRef<HTMLDivElement>(null);
  const [autoScroll, setAutoScroll] = useState(true);

  useEffect(() => {
    const unlisten = listen<LogLine>("pqc://log", (event) => {
      setLogs((prev) => {
        const newLogs = [...prev, event.payload];
        if (newLogs.length > 500) return newLogs.slice(newLogs.length - 500);
        return newLogs;
      });
    });

    return () => {
      unlisten.then(f => f());
    };
  }, []);

  useEffect(() => {
    if (autoScroll && containerRef.current) {
      containerRef.current.scrollTop = containerRef.current.scrollHeight;
    }
  }, [logs, autoScroll]);

  const handleScroll = () => {
    if (containerRef.current) {
      const { scrollTop, scrollHeight, clientHeight } = containerRef.current;
      const isAtBottom = scrollHeight - scrollTop - clientHeight < 10;
      setAutoScroll(isAtBottom);
    }
  };

  const clearLogs = () => setLogs([]);
  
  const copyLogs = () => {
    const text = logs.map(l => `[${l.timestamp}] ${l.line}`).join("\n");
    navigator.clipboard.writeText(text);
  };

  const getLineColor = (line: string) => {
    if (line.includes("Handshake complete")) return "text-green-400 font-bold";
    if (line.toLowerCase().includes("error")) return "text-red-400";
    if (line.includes("[PQC]")) return "text-cyan-400";
    return "text-slate-300";
  };

  return (
    <div className="bg-slate-950 p-4 rounded-lg shadow border border-slate-700 flex flex-col h-full">
      <div className="flex justify-between items-center mb-2">
        <h2 className="text-lg font-semibold text-slate-200">Live Log Stream</h2>
        <div className="flex gap-2">
          <button onClick={clearLogs} className="text-xs bg-slate-800 hover:bg-slate-700 px-2 py-1 rounded text-slate-300 transition-colors">Clear</button>
          <button onClick={copyLogs} className="text-xs bg-slate-800 hover:bg-slate-700 px-2 py-1 rounded text-slate-300 transition-colors">Copy</button>
        </div>
      </div>
      <div 
        ref={containerRef}
        onScroll={handleScroll}
        className="flex-1 overflow-y-auto font-mono text-sm bg-black rounded p-3 border border-slate-800"
      >
        {logs.map((log, i) => (
          <div key={i} className={`whitespace-pre-wrap break-words ${getLineColor(log.line)}`}>
            <span className="text-slate-600 mr-2 text-xs">[{log.timestamp}]</span>
            {log.line}
          </div>
        ))}
        {logs.length === 0 && <div className="text-slate-500 italic">Waiting for logs...</div>}
      </div>
    </div>
  );
}
